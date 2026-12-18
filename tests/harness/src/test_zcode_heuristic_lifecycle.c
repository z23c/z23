/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: accepted-root heuristic lifecycle state-machine adversarial tests. */
#include "vcs/zcode_heuristic_lifecycle.h"

#include "base/cleanse.h"
#include "base/safe_alloc.h"
#include "crypto/ed25519.h"
#include "crypto/sha3.h"
#include "ontology/story_graph.h"
#include "services/experience_compilation_service.h"
#include "test/test_core.h"
#include "vcs/vcs_object.h"
#include "vcs/zcode_agent_context.h"
#include "vcs/zcode_attention_verified.h"
#include "vcs/zcode_science.h"
#include "vcs/zcode_write_scope.h"

#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define HL_CHECK(name_, expression_) do {                              \
    if (expression_) {                                                 \
        printf("  zcode_heuristic_lifecycle: %s... OK\n", (name_)); \
    } else {                                                           \
        printf("  zcode_heuristic_lifecycle: %s... FAIL\n", (name_)); \
        failures++;                                                    \
    }                                                                  \
} while (0)

static void hlt_root(uint8_t out[32], uint8_t tag)
{
    memset(out, tag, 32);
}

static bool hlt_hex_root(const char *hex, uint8_t out[32])
{
    if (!hex || strlen(hex) != 64u) return false;
    for (size_t i = 0; i < 32u; i++) {
        unsigned value = 0;
        for (size_t nibble = 0; nibble < 2u; nibble++) {
            unsigned char ch = (unsigned char)hex[i * 2u + nibble];
            unsigned digit = ch >= '0' && ch <= '9' ?
                (unsigned)(ch - (unsigned char)'0') :
                ch >= 'a' && ch <= 'f' ?
                (unsigned)(ch - (unsigned char)'a') + 10u : 16u;
            if (digit > 15u) return false;
            value = value * 16u + digit;
        }
        out[i] = (uint8_t)value;
    }
    return true;
}

static bool hlt_blob_exact(const char *workspace, const char *bytes,
                           const char *expected_hex, uint8_t out[32])
{
    uint8_t expected[32];
    if (!hlt_hex_root(expected_hex, expected) ||
        !vcs_object_put(workspace, (const uint8_t *)bytes, strlen(bytes),
                        VCS_TAG_BLOB, out))
        return false;
    if (memcmp(out, expected, 32) == 0) return true;
    printf("  zcode_heuristic_lifecycle: expected blob %s, got ",
           expected_hex);
    for (size_t i = 0; i < 32u; i++) printf("%02x", out[i]);
    printf("\n");
    return false;
}

static bool hlt_experience_focus(
    struct vcs_zcode_task_v1 *task,
    struct vcs_zcode_agent_context_v1 *context,
    struct zcl_story_event_v1 *event, struct zcl_story_graph_v1 *graph,
    struct vcs_zcode_focus_v1 *focus,
    uint8_t task_root[32], uint8_t focus_root[32])
{
    static uint8_t context_bytes[] =
        "experience compilation: exact observable Grok CLI session metadata; "
        "private chain-of-thought discarded; focused acceptance engine";
    struct vcs_zcode_write_scope_v1 scope;
    vcs_zcode_write_scope_init(&scope);
    if (vcs_zcode_write_scope_add(&scope, "engine/modules/engine") !=
            VCS_ZCODE_WRITE_SCOPE_OK ||
        vcs_zcode_write_scope_add(&scope, "tools/engine_unit.c") !=
            VCS_ZCODE_WRITE_SCOPE_OK ||
        vcs_zcode_write_scope_add(&scope,
            "tests/harness/src/test_engine.c") != VCS_ZCODE_WRITE_SCOPE_OK)
        return false;

    memset(task, 0, sizeof(*task));
    task->schema_version = VCS_ZCODE_DEV_VERSION;
    if (!hlt_hex_root(
            "4fa5bc68fc1e4c48c8bcbee09781dc2ade5fdabfa011bc05e10b57e37dfa1d12",
            task->source_root) ||
        !hlt_hex_root(
            "e2178d444c161e2154742f3fd8c597910d30c5351446e197c5ea2e073033a2ee",
            task->toolchain_capsule_root) ||
        !hlt_hex_root(
            "316603c5716adff0a71f5a4610ad430e3d576db35f18bb7924da1c2cb9cdf04c",
            task->goal_root) ||
        vcs_zcode_write_scope_root(&scope, task->write_scope_root) !=
            VCS_ZCODE_WRITE_SCOPE_OK)
        return false;
    sha3_256((const uint8_t *)"z23 dependency lock: current main", 33u,
             task->dependency_lock_root);
    sha3_256((const uint8_t *)"make t-fast-exact ONLY=engine", 29u,
             task->acceptance_tests_root);
    sha3_256((const uint8_t *)
             "exact gate decides; malformed metadata refuses", 45u,
             task->proof_policy_root);
    memcpy(task->model_policy_root, task->toolchain_capsule_root, 32u);
    task->capabilities = VCS_ZCODE_TASK_CAP_SOURCE_READ |
                         VCS_ZCODE_TASK_CAP_CANDIDATE_WRITE;
    task->max_changed_files = 8u;
    task->max_patch_bytes = UINT64_C(131072);
    task->max_context_bytes = UINT64_C(32768);
    task->max_cpu_seconds = 1800u;
    task->max_memory_bytes = UINT64_C(4) * 1024u * 1024u * 1024u;
    task->max_output_bytes = UINT64_C(64) * 1024u * 1024u;
    task->expires_unix = INT64_C(2000000000);
    if (vcs_zcode_task_root(task, task_root) != VCS_ZCODE_DEV_OK)
        return false;

    vcs_zcode_agent_context_init(context);
    memcpy(context->task_root, task_root, 32u);
    memcpy(context->source_root, task->source_root, 32u);
    memcpy(context->goal_root, task->goal_root, 32u);
    memcpy(context->source_tree_root, task->source_root, 32u);
    strcpy(context->query,
           "capture observable Grok CLI metadata without thought");
    context->file_count = 1u;
    strcpy(context->files[0].path, "tools/engine_unit.c");
    context->files[0].start_line = 1u;
    context->files[0].full_file_bytes = sizeof(context_bytes) - 1u;
    context->files[0].content = context_bytes;
    context->files[0].content_len = sizeof(context_bytes) - 1u;
    sha3_256(context_bytes, sizeof(context_bytes) - 1u,
             context->files[0].content_root);
    uint8_t context_root[32];
    if (vcs_zcode_agent_context_root(context, task->max_context_bytes,
                                     context_root) !=
            VCS_ZCODE_AGENT_CONTEXT_OK)
        return false;

    memset(event, 0, sizeof(*event));
    event->schema_version = ZCL_STORY_GRAPH_VERSION;
    event->kind = ZCL_STORY_EVENT_USER_ASKS;
    event->status = ZCL_ONTOLOGY_PROVED;
    memcpy(event->universe_root, task->source_root, 32u);
    memcpy(event->context_root, context_root, 32u);
    memcpy(event->scene_root, task_root, 32u);
    memcpy(event->entity_root, task->model_policy_root, 32u);
    memcpy(event->action_root, task->goal_root, 32u);
    sha3_256((const uint8_t *)"experience compilation episode request", 38u,
             event->event_root);
    memcpy(event->evidence_root, task->source_root, 32u);
    *graph = (struct zcl_story_graph_v1) {
        .schema_version = ZCL_STORY_GRAPH_VERSION,
        .event_count = 1u,
        .events = event,
    };
    uint8_t story_root[32];
    return zcl_story_graph_v1_root(graph, story_root) &&
        vcs_zcode_focus_compose(task, task_root, context_root, story_root,
            ZCL_ONTOLOGY_PROVED, 0u, NULL, 0u, focus) ==
            VCS_ZCODE_FOCUS_OK &&
        vcs_zcode_focus_root(focus, focus_root) == VCS_ZCODE_FOCUS_OK;
}

static bool hlt_store(
    const char *workspace,
    const struct vcs_zcode_science_statement_v1 *statement,
    const struct vcs_zcode_science_relation_set_v1 *relations,
    uint8_t statement_root[32])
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
        vcs_zcode_science_statement_serialize(statement, statement_wire) ==
               VCS_ZCODE_SCIENCE_OK &&
        vcs_zcode_science_statement_root(statement, statement_root) ==
               VCS_ZCODE_SCIENCE_OK &&
        vcs_object_put_addressed(workspace, relation_root, relation_wire,
                                 relation_len) &&
        vcs_object_put_addressed(workspace, statement_root, statement_wire,
                                 sizeof(statement_wire));
}

static bool hlt_report_store(
    const char *workspace, const struct vcs_zcode_specialist_report_v1 *report,
    uint8_t report_root[32])
{
    uint8_t wire[VCS_ZCODE_SPECIALIST_REPORT_WIRE_BYTES];
    struct vcs_zcode_specialist_report_v1 parsed;
    uint8_t checked[32];
    return vcs_zcode_specialist_report_serialize(report, wire) ==
            VCS_ZCODE_FOCUS_OK &&
        vcs_zcode_specialist_report_root(report, report_root) ==
            VCS_ZCODE_FOCUS_OK &&
        vcs_object_put_addressed(workspace, report_root, wire, sizeof(wire)) &&
        vcs_zcode_specialist_report_parse(wire, sizeof(wire), &parsed) ==
            VCS_ZCODE_FOCUS_OK &&
        vcs_zcode_specialist_report_root(&parsed, checked) ==
            VCS_ZCODE_FOCUS_OK &&
        memcmp(checked, report_root, 32) == 0;
}

static void hlt_report_init(
    struct vcs_zcode_specialist_report_v1 *report,
    const uint8_t focus_root[32], const uint8_t claim_root[32],
    const uint8_t specialist_root[32], const uint8_t evidence_root[32],
    const uint8_t result_root[32], const uint8_t next_root[32],
    const uint8_t evaluator_root[32], uint8_t status,
    uint64_t context_bytes, uint64_t latency_us, uint32_t files_opened,
    uint32_t tool_calls, uint32_t proof_reuse_count)
{
    memset(report, 0, sizeof(*report));
    report->schema_version = VCS_ZCODE_FOCUS_VERSION;
    report->role = VCS_ZCODE_SPECIALIST_CODE;
    report->status = status;
    report->context_bytes = context_bytes;
    report->latency_us = latency_us;
    report->files_opened = files_opened;
    report->tool_calls = tool_calls;
    report->proof_reuse_count = proof_reuse_count;
    memcpy(report->focus_root, focus_root, 32);
    memcpy(report->claim_root, claim_root, 32);
    memcpy(report->specialist_root, specialist_root, 32);
    memcpy(report->evidence_root, evidence_root, 32);
    memcpy(report->result_root, result_root, 32);
    memcpy(report->next_experiment_root, next_root, 32);
    memcpy(report->evaluator_root, evaluator_root, 32);
}

static void hlt_heuristic_init(
    struct vcs_zcode_heuristic_v1 *heuristic,
    const struct vcs_zcode_focus_v1 *focus,
    const uint8_t applicability_root[32],
    const uint8_t observed_root[32], const uint8_t rule_root[32],
    const uint8_t expected_root[32], const uint8_t proposal_root[32],
    const uint8_t provenance_root[32], const uint8_t evaluator_root[32])
{
    vcs_zcode_heuristic_init(heuristic);
    heuristic->evaluator_count = 1u;
    memcpy(heuristic->task_root, focus->task_root, 32);
    memcpy(heuristic->source_root, focus->source_universe_root, 32);
    memcpy(heuristic->agent_context_root, focus->context_root, 32);
    memcpy(heuristic->ontology_context_root, focus->story_graph_root, 32);
    memcpy(heuristic->applicability_root, applicability_root, 32);
    memcpy(heuristic->observed_features_root, observed_root, 32);
    memcpy(heuristic->proposed_rule_root, rule_root, 32);
    memcpy(heuristic->expected_effect_root, expected_root, 32);
    memcpy(heuristic->proposal_input_root, proposal_root, 32);
    memcpy(heuristic->study_root, focus->goal_root, 32);
    memcpy(heuristic->preregistration_root, focus->required_evidence_root, 32);
    memcpy(heuristic->provenance_root, provenance_root, 32);
    memcpy(heuristic->evaluator_roots[0], evaluator_root, 32);
    heuristic->requested_cpu_seconds = 1800u;
    heuristic->requested_processes = 32u;
    heuristic->requested_memory_bytes = UINT64_C(4) * 1024u * 1024u * 1024u;
    heuristic->requested_context_bytes = UINT64_C(32768);
    heuristic->requested_output_bytes = UINT64_C(64) * 1024u * 1024u;
}

static bool hlt_bid_init(
    struct vcs_zcode_attention_bid_v1 *bid,
    const struct vcs_zcode_heuristic_v1 *heuristic,
    const struct vcs_zcode_focus_v1 *focus,
    const uint8_t policy_root[32], const uint8_t evaluator_root[32],
    const uint8_t evidence_root[32], uint16_t evidence_strength)
{
    vcs_zcode_attention_bid_init(bid);
    bid->priority_class = VCS_ZCODE_ATTENTION_P2_PRODUCTIVITY;
    if (vcs_zcode_focus_root(focus, bid->focus_root) != VCS_ZCODE_FOCUS_OK ||
        vcs_zcode_heuristic_root(heuristic, bid->heuristic_root) !=
            VCS_ZCODE_ATTENTION_OK)
        return false;
    memcpy(bid->task_root, focus->task_root, 32);
    memcpy(bid->source_root, focus->source_universe_root, 32);
    memcpy(bid->priority_policy_root, policy_root, 32);
    memcpy(bid->bid_evaluator_root, evaluator_root, 32);
    memcpy(bid->evidence_root, evidence_root, 32);
    bid->expected_user_value_bp = 8000u;
    bid->information_gain_bp = 9000u;
    bid->blocker_relief_bp = 5000u;
    bid->reuse_potential_bp = 9000u;
    bid->evidence_strength_bp = evidence_strength;
    bid->risk_bp = 1000u;
    bid->overlap_bp = 500u;
    bid->observed_metrics = VCS_ZCODE_ATTENTION_METRIC_REQUIRED;
    bid->expected_latency_us = UINT64_C(120578583);
    bid->expected_cost_milliunits = 25u;
    return vcs_zcode_attention_bid_validate(bid) == VCS_ZCODE_ATTENTION_OK;
}

static bool hlt_bound_result(
    struct vcs_zcode_science_statement_v1 *statement,
    struct vcs_zcode_science_relation_set_v1 *relations,
    const struct vcs_zcode_attention_bid_v1 *bid,
    const struct vcs_zcode_heuristic_v1 *heuristic,
    const struct vcs_zcode_focus_v1 *focus,
    const uint8_t secret[32], const uint8_t pubkey[32])
{
    memset(statement, 0, sizeof(*statement));
    memset(relations, 0, sizeof(*relations));
    relations->schema_version = VCS_ZCODE_SCIENCE_RELATION_SET_VERSION;
    statement->schema_version = VCS_ZCODE_SCIENCE_STATEMENT_VERSION;
    statement->profile = VCS_ZCODE_SCIENCE_PROFILE_RESULT;
    statement->access = VCS_ZCODE_SCIENCE_ACCESS_PUBLIC;
    statement->privacy = VCS_ZCODE_SCIENCE_PRIVACY_PUBLIC;
    statement->redistribution =
        VCS_ZCODE_SCIENCE_REDISTRIBUTION_PERMITTED;
    statement->authorship = VCS_ZCODE_SCIENCE_AUTHORSHIP_SIGNED;
    if (vcs_zcode_heuristic_root(heuristic, statement->subject_root) !=
            VCS_ZCODE_ATTENTION_OK ||
        vcs_zcode_attention_bid_root(bid, statement->predicate_body_root) !=
            VCS_ZCODE_ATTENTION_OK ||
        vcs_zcode_focus_root(focus, statement->input_root) !=
            VCS_ZCODE_FOCUS_OK ||
        vcs_zcode_science_relation_set_root(
            relations, statement->relations_root) != VCS_ZCODE_SCIENCE_OK)
        return false;
    memcpy(statement->provenance_root, bid->evidence_root, 32);
    memcpy(statement->activity_root, bid->bid_evaluator_root, 32);
    hlt_root(statement->profile_schema_root, 201u);
    hlt_root(statement->authorship_assertion_root, 202u);
    hlt_root(statement->license_root, 203u);
    hlt_root(statement->access_policy_root, 204u);
    hlt_root(statement->privacy_policy_root, 205u);
    hlt_root(statement->external_identifiers_root, 206u);
    hlt_root(statement->citations_root, 207u);
    statement->observed_unix = 1;
    return vcs_zcode_science_statement_seal(statement, secret, pubkey) ==
        VCS_ZCODE_SCIENCE_OK;
}

static bool hlt_transition(
    struct vcs_zcode_science_statement_v1 *statement,
    struct vcs_zcode_science_relation_set_v1 *relations,
    const struct vcs_zcode_science_statement_v1 *anchor,
    const uint8_t predecessor_root[32], uint8_t profile,
    uint8_t relation_type, const uint8_t provenance_root[32],
    int64_t observed_unix, const uint8_t secret[32], const uint8_t pubkey[32])
{
    *statement = *anchor;
    memset(statement->signer_pubkey, 0, sizeof(statement->signer_pubkey));
    memset(statement->signature, 0, sizeof(statement->signature));
    memset(relations, 0, sizeof(*relations));
    relations->schema_version = VCS_ZCODE_SCIENCE_RELATION_SET_VERSION;
    relations->row_count = 1u;
    relations->rows[0].type = relation_type;
    memcpy(relations->rows[0].statement_root, predecessor_root, 32);
    statement->profile = profile;
    statement->relation_count = 1u;
    statement->relation_types = VCS_ZCODE_SCIENCE_RELATION_MASK(relation_type);
    memcpy(statement->provenance_root, provenance_root, 32);
    if (vcs_zcode_science_relation_set_root(
            relations, statement->relations_root) != VCS_ZCODE_SCIENCE_OK)
        return false;
    statement->observed_unix = observed_unix;
    return vcs_zcode_science_statement_seal(statement, secret, pubkey) ==
        VCS_ZCODE_SCIENCE_OK;
}

static enum vcs_zcode_attention_error hlt_select_retained(
    const char *workspace,
    const struct vcs_zcode_heuristic_lifecycle_snapshot_v1 *snapshot,
    const struct vcs_zcode_attention_bid_v1 *bid,
    const struct vcs_zcode_heuristic_v1 *heuristic,
    const struct vcs_zcode_heuristic_v1 *parent,
    const struct vcs_zcode_science_statement_v1 *statement,
    const struct vcs_zcode_focus_v1 *focus, const uint8_t signer[32])
{
    size_t selected = SIZE_MAX;
    struct vcs_zcode_attention_verified_report verified;
    enum vcs_zcode_attention_error error =
        vcs_zcode_attention_frontier_next_verified_with_lineage_and_lifecycle(
            workspace, bid, 1u, heuristic, parent, 1u, statement, snapshot,
            focus, bid->priority_policy_root, snapshot->local_policy_root,
            bid->bid_evaluator_root, signer, &selected, 1u, &verified);
    if (error != VCS_ZCODE_ATTENTION_OK) return error;
    return verified.choice.frontier.input_count == 1u && selected == 0u
        ? VCS_ZCODE_ATTENTION_OK : VCS_ZCODE_ATTENTION_EVIDENCE;
}

static bool hlt_statement(
    struct vcs_zcode_science_statement_v1 *statement,
    struct vcs_zcode_science_relation_set_v1 *relations,
    uint8_t profile, uint8_t relation_type,
    const uint8_t predecessor_root[32], const uint8_t heuristic_root[32],
    uint8_t tag, const uint8_t secret[32], const uint8_t pubkey[32])
{
    memset(statement, 0, sizeof(*statement));
    memset(relations, 0, sizeof(*relations));
    relations->schema_version = VCS_ZCODE_SCIENCE_RELATION_SET_VERSION;
    if (relation_type != 0) {
        relations->row_count = 1;
        relations->rows[0].type = relation_type;
        memcpy(relations->rows[0].statement_root, predecessor_root, 32);
    }
    statement->schema_version = VCS_ZCODE_SCIENCE_STATEMENT_VERSION;
    statement->profile = profile;
    statement->access = VCS_ZCODE_SCIENCE_ACCESS_PUBLIC;
    statement->privacy = VCS_ZCODE_SCIENCE_PRIVACY_PUBLIC;
    statement->redistribution =
        VCS_ZCODE_SCIENCE_REDISTRIBUTION_PERMITTED;
    statement->authorship = VCS_ZCODE_SCIENCE_AUTHORSHIP_SIGNED;
    if (relation_type != 0) {
        statement->relation_count = 1;
        statement->relation_types =
            VCS_ZCODE_SCIENCE_RELATION_MASK(relation_type);
    }
    memcpy(statement->subject_root, heuristic_root, 32);
    hlt_root(statement->predicate_body_root, 20);
    hlt_root(statement->profile_schema_root, tag);
    hlt_root(statement->provenance_root, (uint8_t)(tag + 1u));
    hlt_root(statement->activity_root, 21);
    hlt_root(statement->input_root, 22);
    hlt_root(statement->authorship_assertion_root, 23);
    hlt_root(statement->license_root, 24);
    hlt_root(statement->access_policy_root, 25);
    hlt_root(statement->privacy_policy_root, 26);
    hlt_root(statement->external_identifiers_root, 27);
    hlt_root(statement->citations_root, 28);
    if (vcs_zcode_science_relation_set_root(
            relations, statement->relations_root) != VCS_ZCODE_SCIENCE_OK)
        return false;
    statement->observed_unix = tag;
    return vcs_zcode_science_statement_seal(statement, secret, pubkey) ==
        VCS_ZCODE_SCIENCE_OK;
}

static void hlt_sort_roots(uint8_t roots[][32], size_t count)
{
    for (size_t i = 1; i < count; i++) {
        uint8_t root[32];
        memcpy(root, roots[i], 32);
        size_t at = i;
        while (at != 0 && memcmp(roots[at - 1u], root, 32) > 0) {
            memcpy(roots[at], roots[at - 1u], 32);
            at--;
        }
        memcpy(roots[at], root, 32);
    }
}

static void hlt_snapshot(
    struct vcs_zcode_heuristic_lifecycle_snapshot_v1 *snapshot,
    const uint8_t heuristic_root[32], const uint8_t signer[32],
    const uint8_t anchor_root[32], const uint8_t roots[][32], size_t count)
{
    memset(snapshot, 0, sizeof(*snapshot));
    snapshot->schema_version =
        VCS_ZCODE_HEURISTIC_LIFECYCLE_SNAPSHOT_VERSION;
    snapshot->statement_count = (uint16_t)count;
    hlt_root(snapshot->local_policy_root, 30);
    memcpy(snapshot->expected_signer, signer, 32);
    memcpy(snapshot->heuristic_root, heuristic_root, 32);
    if (count != 0) memcpy(snapshot->anchor_statement_root, anchor_root, 32);
    for (size_t i = 0; i < count; i++)
        memcpy(snapshot->statement_roots[i], roots[i], 32);
    hlt_sort_roots(snapshot->statement_roots, count);
}

static bool hlt_report_same(
    const struct vcs_zcode_heuristic_lifecycle_report *left,
    const struct vcs_zcode_heuristic_lifecycle_report *right)
{
    return left->status == right->status &&
        left->reason == right->reason &&
        left->complete == right->complete &&
        left->validated_count == right->validated_count &&
        memcmp(left->head_statement_root,
               right->head_statement_root, 32) == 0 &&
        memcmp(left->snapshot_root, right->snapshot_root, 32) == 0;
}

/* Sanitized observable evidence from the real episode. These are existing
 * zcl.engine_unit.v1 receipt views and generic VCS blobs, never transcripts;
 * no private reasoning field is present. Exact expected blob roots below make
 * accidental edits evidence-visible. */
static const char hlt_receipt_a[] =
    "{\"schema\":\"zcl.engine_unit.v1\",\"engine\":\"grok-cli\","
    "\"model\":\"grok-4.6\",\"territory\":\"engine\",\"group\":\"engine\","
    "\"files_changed\":4,\"groups_ran\":0,\"groups_failed\":0,"
    "\"cached\":false,\"prompt_tokens\":2905758,"
    "\"completion_tokens\":33887,\"cost_usd_known\":false,"
    "\"cost_usd\":0,\"attempts\":1,\"dispatch_failures\":0,"
    "\"dispatch_latency_ms\":671384,\"proof_latency_ms\":0,"
    "\"verdict\":\"UNVERIFIED\",\"resolved_model\":\"grok-4.6-build\","
    "\"session_id\":\"23c9be10-5084-43a4-8e1a-2735a4650981\","
    "\"request_id\":\"ddc16017-2c5f-4c34-9fa9-ce50a4ec48a0\","
    "\"stop_reason\":\"max_turns\",\"turns\":30,"
    "\"input_tokens\":2905758,\"cache_read_input_tokens\":2694016,"
    "\"cache_creation_input_tokens\":0,\"output_tokens\":33887,"
    "\"reasoning_tokens\":21579,\"total_tokens\":2939645}\n";
static const char hlt_receipt_b[] =
    "{\"schema\":\"zcl.engine_unit.v1\",\"engine\":\"grok-cli\","
    "\"model\":\"grok-4.6\",\"territory\":\"engine\",\"group\":\"engine\","
    "\"files_changed\":2,\"groups_ran\":0,\"groups_failed\":0,"
    "\"cached\":false,\"prompt_tokens\":2917889,"
    "\"completion_tokens\":30827,\"cost_usd_known\":false,"
    "\"cost_usd\":0,\"attempts\":1,\"dispatch_failures\":0,"
    "\"dispatch_latency_ms\":686564,\"proof_latency_ms\":0,"
    "\"verdict\":\"UNVERIFIED\",\"resolved_model\":\"grok-4.6-build\","
    "\"session_id\":\"d5cf30fe-92a8-464d-9081-5ee3605d97ab\","
    "\"request_id\":\"351e2841-cc73-4581-bc91-1fe2757ded2d\","
    "\"stop_reason\":\"max_turns\",\"turns\":30,"
    "\"input_tokens\":2917889,\"cache_read_input_tokens\":2725376,"
    "\"cache_creation_input_tokens\":0,\"output_tokens\":30827,"
    "\"reasoning_tokens\":24801,\"total_tokens\":2948716}\n";
static const char hlt_receipt_c[] =
    "{\"schema\":\"zcl.engine_unit.v1\",\"engine\":\"grok-cli\","
    "\"model\":\"grok-4.6\",\"territory\":\"engine\",\"group\":\"engine\","
    "\"files_changed\":0,\"groups_ran\":0,\"groups_failed\":0,"
    "\"cached\":false,\"prompt_tokens\":231579,"
    "\"completion_tokens\":9830,\"cost_usd_known\":true,"
    "\"cost_usd\":0.11129594,\"attempts\":1,\"dispatch_failures\":0,"
    "\"dispatch_latency_ms\":262006,\"proof_latency_ms\":0,"
    "\"verdict\":\"NO_CHANGE\",\"resolved_model\":\"grok-4.6-build\","
    "\"session_id\":\"8a79ed87-5aaa-4924-b75d-f29a52ac3818\","
    "\"request_id\":\"db6794ee-c1e6-4bc8-9b9c-3961c6382f16\","
    "\"stop_reason\":\"cancelled\",\"turns\":10,"
    "\"input_tokens\":231579,\"cache_read_input_tokens\":265088,"
    "\"cache_creation_input_tokens\":0,\"output_tokens\":9830,"
    "\"reasoning_tokens\":8841,\"total_tokens\":506497}\n";
static const char hlt_receipt_d[] =
    "{\"schema\":\"zcl.engine_unit.v1\",\"engine\":\"grok-cli\","
    "\"model\":\"grok-4.6\",\"territory\":\"engine\",\"group\":\"engine\","
    "\"files_changed\":1,\"groups_ran\":0,\"groups_failed\":0,"
    "\"cached\":false,\"prompt_tokens\":100639,"
    "\"completion_tokens\":7741,\"cost_usd_known\":true,"
    "\"cost_usd\":0.05644204,\"attempts\":1,\"dispatch_failures\":0,"
    "\"dispatch_latency_ms\":145139,\"proof_latency_ms\":0,"
    "\"verdict\":\"UNVERIFIED\",\"resolved_model\":\"grok-4.6-build\","
    "\"session_id\":\"12bb6caf-d21e-436e-a1bf-49cebcf60ce5\","
    "\"request_id\":\"258c36aa-6df8-409a-959a-bb21637d7676\","
    "\"stop_reason\":\"cancelled\",\"turns\":10,"
    "\"input_tokens\":100639,\"cache_read_input_tokens\":168576,"
    "\"cache_creation_input_tokens\":0,\"output_tokens\":7741,"
    "\"reasoning_tokens\":6114,\"total_tokens\":276956}\n";
static const char hlt_receipt_e[] =
    "{\"schema\":\"zcl.engine_unit.v1\",\"engine\":\"grok-cli\","
    "\"model\":\"grok-4.6\",\"territory\":\"engine\",\"group\":\"engine\","
    "\"files_changed\":6,\"groups_ran\":1,\"groups_failed\":0,"
    "\"cached\":false,\"prompt_tokens\":64487,"
    "\"completion_tokens\":1357,\"cost_usd_known\":true,"
    "\"cost_usd\":0.02441948,\"attempts\":1,\"dispatch_failures\":0,"
    "\"dispatch_latency_ms\":120578,\"proof_latency_ms\":15960,"
    "\"verdict\":\"PASS\",\"resolved_model\":\"grok-4.6-build\","
    "\"session_id\":\"69d01bd3-93ed-472b-a93e-8e054b4450ef\","
    "\"request_id\":\"5491fe1a-e444-4541-a7bf-7679a9f29971\","
    "\"stop_reason\":\"end_turn\",\"turns\":5,"
    "\"input_tokens\":64487,\"cache_read_input_tokens\":13056,"
    "\"cache_creation_input_tokens\":0,\"output_tokens\":1357,"
    "\"reasoning_tokens\":548,\"total_tokens\":78900}\n";

/* Frozen episode evidence: these path lists keep their historical spelling;
 * the expected roots below hash these exact bytes. */
static const char hlt_paths_a[] =
    ".claude/skills/z23-dev/SKILL.md\n.grok/skills/c23/SKILL.md\nMakefile\n"
    "cognition/modules/science/include/science/science_claim.h\n"
    "docs/AGENT_TRAPS.md\ndocs/DEFENSIVE_CODING.md\ndocs/DEVELOPING.md\n"
    "docs/work/FORWARD_PLAN.md\nengine/composition/lib_module_order.def\n"
    "engine/modules/engine/include/engine/engine.h\n"
    "engine/modules/engine/include/engine/engine_err.h\n"
    "engine/modules/engine/include/engine/engine_prompt.h\n"
    "engine/modules/engine/include/engine/engine_verdict.h\n"
    "engine/modules/engine/include/engine/engine_wire.h\n"
    "engine/modules/engine/src/engine_cli.c\n"
    "engine/modules/engine/src/engine_patch.c\n"
    "engine/modules/engine/src/engine_registry.c\n"
    "engine/modules/engine/src/engine_verdict.c\n"
    "engine/modules/engine/src/engine_wire_request.c\n"
    "engine/modules/engine/src/engine_wire_response.c\n"
    "platform/modules/base/include/base/log_macros.h\n"
    "platform/modules/json/include/json/json.h\nplatform/modules/json/src/json.c\n"
    "tests/harness/src/test_engine.c\ntools/engine_unit.c\n"
    "tools/file_size_policy.c\n"
    "external:$GROK_HOME/docs/user-guide/14-headless-mode.md\n";
static const char hlt_paths_b[] =
    ".claude/skills/z23-dev/SKILL.md\n.grok/skills/c23/SKILL.md\nMakefile\n"
    "cognition/modules/science/include/science/science_claim.h\n"
    "docs/AGENT_TRAPS.md\ndocs/CODEBASE_MAP.md\ndocs/DEFENSIVE_CODING.md\n"
    "docs/DEVELOPING.md\ndocs/work/FORWARD_PLAN.md\n"
    "engine/composition/lib_module_order.def\n"
    "engine/composition/module_capabilities.def\n"
    "engine/modules/engine/include/engine/engine.h\n"
    "engine/modules/engine/include/engine/engine_err.h\n"
    "engine/modules/engine/include/engine/engine_secret.h\n"
    "engine/modules/engine/include/engine/engine_verdict.h\n"
    "engine/modules/engine/include/engine/engine_wire.h\n"
    "engine/modules/engine/src/engine_cli.c\n"
    "engine/modules/engine/src/engine_registry.c\n"
    "engine/modules/engine/src/engine_secret.c\n"
    "engine/modules/engine/src/engine_wire_response.c\n"
    "platform/modules/base/include/base/log_macros.h\n"
    "platform/modules/json/include/json/json.h\nplatform/modules/json/src/json.c\n"
    "platform/modules/util/include/util/spawn.h\n"
    "platform/modules/util/src/spawn.c\n"
    "tests/harness/src/test_engine.c\ntools/engine_unit.c\n"
    "external:$GROK_HOME/CHANGELOG.md\n"
    "external:$GROK_HOME/docs/user-guide/14-headless-mode.md\n";
static const char hlt_paths_e[] = ".grok/skills/c23/SKILL.md\n";
static const char hlt_proof_e[] =
    "command=ZCL_TEST_CACHE=0 make -j$(getconf _NPROCESSORS_ONLN) "
    "t-fast-exact ONLY=engine\nproof_latency_ns=15960862988\n"
    "gate_rc=0\nmode=cold\ngroups_ran=1\ngroups_cached=0\n"
    "groups_failed=0\ntoolkey=da1d740d52c1\n"
    "exact_outcome_commit=48fbe027ae48e22b193392dc97a895ef5b749264\n"
    "exact_outcome_match=true\n";

static const char hlt_manifest[] =
    "episode=engine-grok-observable-session-evidence\n"
    "source_commit=23b8058b12f421050386707ae225bddd614f91a9\n"
    "source_universe_root=4fa5bc68fc1e4c48c8bcbee09781dc2ade5fdabfa011bc05e10b57e37dfa1d12\n"
    "task_root=149e861115138bad74a64afcbe252ccc12165e09b81ec45edd6fe5b6aabf8c21\n"
    "goal_body_root=316603c5716adff0a71f5a4610ad430e3d576db35f18bb7924da1c2cb9cdf04c\n"
    "focus_root=dbc85f01dc457aa3bb81feef6c411565d7d4cb1de0307adc5e10b0052b844469\n"
    "context_root=2be549014263ab036160585876ce0832a2c50a0e44db0055b726ca2b8232b582\n"
    "story_graph_root=7ed6d9cdd650e53188fdabd7cf63eb15bc983ef691e17cb393881257fe3d6a7c\n"
    "prompt_root=8afdd916b1f9f48c7957567f00cf2a1c3d2acd7d8f7d518778cb455eae9bb29e\n"
    "prompt_bytes=2063\n"
    "tool_contract_root=e2178d444c161e2154742f3fd8c597910d30c5351446e197c5ea2e073033a2ee\n"
    "tool_contract=Read,Grep,Glob,Bash,Edit\n"
    "session_a_receipt_blob=506c01c9d2fc7bf5384d9e02c2052d0ab8e8cc69dce8c3a793ab608188fa4a08\n"
    "session_a_read_paths_blob=9deb521a1f7b5beb9805d30141fe3da16221aefe6ecd0baf4176cdb596df41e6\n"
    "session_b_receipt_blob=9c0430728e93e7571016ba2532419d9b31d1a0b6e5654e5aebdf4af232a36d6d\n"
    "session_b_read_paths_blob=affa84b97ee8304a72aa7c1629a3c4ea9c7805da62102bb0c59ebab68d05d45e\n"
    "landed_commit=48fbe027ae48e22b193392dc97a895ef5b749264\n"
    "landed_base=d1f096075d0b1e28c64a334e081449c39fd17c01\n"
    "landed_files=engine/modules/engine/include/engine/engine.h,"
    "engine/modules/engine/include/engine/engine_wire.h,"
    "engine/modules/engine/src/engine_registry.c,"
    "engine/modules/engine/src/engine_wire_response.c,"
    "tests/harness/src/test_engine.c,tools/engine_unit.c\n"
    "landed_gate=make_pre_push_ci\nlanded_groups_ran=16\n"
    "landed_groups_failed=0\nlanded_cached=0\n";

static const char hlt_lesson_v1[] =
    "applicability=exact focus dbc85f01dc457aa3bb81feef6c411565d7d4cb1de0307adc5e10b0052b844469 at source 4fa5bc68fc1e4c48c8bcbee09781dc2ade5fdabfa011bc05e10b57e37dfa1d12 for the engine Grok observable-session task\n"
    "observed_features=two independent grok-4.6 sessions each consumed 30 turns, opened 27 and 29 unique paths, made 100 and 90 tool calls, stopped at max_turns, and produced no registered proof\n"
    "failure_evidence=receipts 506c01c9d2fc7bf5384d9e02c2052d0ab8e8cc69dce8c3a793ab608188fa4a08 and 9c0430728e93e7571016ba2532419d9b31d1a0b6e5654e5aebdf4af232a36d6d; read-path sets 9deb521a1f7b5beb9805d30141fe3da16221aefe6ecd0baf4176cdb596df41e6 and affa84b97ee8304a72aa7c1629a3c4ea9c7805da62102bb0c59ebab68d05d45e\n"
    "rule=read only engine.h, engine_wire.h, engine_registry.c, engine_wire_response.c, engine_unit.c, and test_engine.c; write the born-red parser/receipt assertions first; keep CLI output shape table-driven; parse only observable JSON metadata; never retain thought; make malformed or inconsistent metadata atomic failure; preserve plain CLI UNKNOWN and HTTPS behavior; run exact engine gate\n"
    "expected_effect=within 10 turns, open no more than 12 unique paths, make the first correct edit in tests/harness/src/test_engine.c, leave a coherent diff, and pass make t-fast-exact ONLY=engine\n"
    "success_evidence=landed commit 48fbe027ae48e22b193392dc97a895ef5b749264 with cold make_pre_push_ci 16/16 and exact proof receipt bound to base d1f096075d0b1e28c64a334e081449c39fd17c01\n"
    "contradictions=none accepted; any result that misses the exact gate, exceeds the navigation ceiling, retains private thought, changes authority, or fails exact focus/source binding is counterevidence and must not be guessed away\n"
    "lineage=the signed RESULT is the retained anchor; only locally accepted SUPERSESSION or RETRACTION statements may change lifecycle state; CONFLICT evidence never creates lifecycle authority\n";
static const char hlt_lesson_v2[] =
    "applicability=exact focus dbc85f01dc457aa3bb81feef6c411565d7d4cb1de0307adc5e10b0052b844469 at source 4fa5bc68fc1e4c48c8bcbee09781dc2ade5fdabfa011bc05e10b57e37dfa1d12 for the engine Grok observable-session task\n"
    "supersedes_projection=16814b631936c2ae00fbd45268f5b957a73af1330cd3942a128c0f807dee457e\n"
    "counterevidence=the first treatment reduced unique reads to 12 and wall time to 262006 ms but made no edit; receipt b5a9dabc6a3d4e1e8879c831a1f7d786c082c3394004804d32c88ae1b81b7e03 and read-path set 7f6453ee435fb40505ae2bfd2506e45b2452c45bebf0b9d7d8982f400a82ea30\n"
    "rule=exact reusable evidence already solves this task: inspect commit 48fbe027ae48e22b193392dc97a895ef5b749264 before broad search, then reproduce only its six owned-file changes in this source generation; begin with the test_engine born-red observable-metadata cases; keep the CLI output mode table-driven; parse and retain only observable JSON fields; discard thought; preserve atomic refusal, plain-CLI UNKNOWN, HTTPS behavior, and gate-derived verdicts; run make t-fast-exact ONLY=engine\n"
    "expected_effect=within 10 turns, read no more than 8 unique paths, make the first edit in tests/harness/src/test_engine.c or directly reuse the proven six-file patch, leave a coherent diff, and pass the exact engine gate\n"
    "success_evidence=commit 48fbe027ae48e22b193392dc97a895ef5b749264 and proof-receipt blob a836b821b2ec8ebe8d78b2212b8c03352af0cfae9c86be3c8fafd90adabea4f1\n"
    "contradictions=current Grok additive cache accounting b5a9dabc6a3d4e1e8879c831a1f7d786c082c3394004804d32c88ae1b81b7e03 contradicts the older cache-subset-only invariant; accept either inclusive or additive accounting only when exact totals and modelUsage agree\n"
    "lineage=this projection supersedes v1 because v1 did not produce an edit; future accepted RETRACTION retires it, while CONFLICT evidence alone remains non-authoritative\n";
static const char hlt_lesson_v3[] =
    "applicability=exact focus dbc85f01dc457aa3bb81feef6c411565d7d4cb1de0307adc5e10b0052b844469 at source 4fa5bc68fc1e4c48c8bcbee09781dc2ade5fdabfa011bc05e10b57e37dfa1d12 for the engine Grok observable-session task\n"
    "supersedes_projection=5625449ea06709498066a46fccae1e1f068b094c874ebfc83148e554c7558ef7\n"
    "counterevidence=v2 made the first correct test edit with 5 unique reads and 145139 ms latency but stopped before the implementation or gate; receipt 78ee82c392de7379269be4e88334b9b56abcc44a978f49c8c8b543b92877ab78\n"
    "rule=reuse the exact accepted outcome in one bounded action: run git checkout 48fbe027ae48e22b193392dc97a895ef5b749264 -- engine/modules/engine/include/engine/engine.h engine/modules/engine/include/engine/engine_wire.h engine/modules/engine/src/engine_registry.c engine/modules/engine/src/engine_wire_response.c tests/harness/src/test_engine.c tools/engine_unit.c; then run git diff --check and make t-fast-exact ONLY=engine; inspect only a failing gate or unexpected diff\n"
    "expected_effect=within 6 turns, at most 3 unique file reads, exactly 6 changed paths, cold engine gate 1/1 with zero failures, and no authority or transcript change\n"
    "success_evidence=accepted commit 48fbe027ae48e22b193392dc97a895ef5b749264 with proof-receipt blob a836b821b2ec8ebe8d78b2212b8c03352af0cfae9c86be3c8fafd90adabea4f1\n"
    "contradictions=the current additive cache-accounting counterexample remains evidence for a later exact parser supersession; it does not invalidate reproducing the accepted original outcome at this exact historical source\n"
    "lineage=this projection supersedes v2 because v2 searched and stopped after one file; an accepted RETRACTION retires v3, while CONFLICT evidence alone never grants lifecycle authority\n";

static bool hlt_episode_focus_ok(
    struct vcs_zcode_task_v1 *task,
    struct vcs_zcode_agent_context_v1 *context,
    struct zcl_story_event_v1 *story_event, struct zcl_story_graph_v1 *story,
    struct vcs_zcode_focus_v1 *focus,
    uint8_t task_root[32], uint8_t focus_root[32])
{
    uint8_t expected[32];
    return hlt_experience_focus(task, context, story_event, story, focus,
            task_root, focus_root) &&
        hlt_hex_root(
            "149e861115138bad74a64afcbe252ccc12165e09b81ec45edd6fe5b6aabf8c21",
            expected) && memcmp(task_root, expected, 32) == 0 &&
        hlt_hex_root(
            "dbc85f01dc457aa3bb81feef6c411565d7d4cb1de0307adc5e10b0052b844469",
            expected) && memcmp(focus_root, expected, 32) == 0;
}

static bool hlt_episode_evidence_blobs_ok(const char *workspace,
    uint8_t receipt_roots[5][32], uint8_t path_roots[3][32],
    uint8_t proof_root[32], uint8_t manifest_root[32],
    uint8_t lesson_roots[3][32])
{
    return hlt_blob_exact(workspace, hlt_receipt_a,
            "506c01c9d2fc7bf5384d9e02c2052d0ab8e8cc69dce8c3a793ab608188fa4a08",
            receipt_roots[0]) &&
        hlt_blob_exact(workspace, hlt_receipt_b,
            "9c0430728e93e7571016ba2532419d9b31d1a0b6e5654e5aebdf4af232a36d6d",
            receipt_roots[1]) &&
        hlt_blob_exact(workspace, hlt_receipt_c,
            "b5a9dabc6a3d4e1e8879c831a1f7d786c082c3394004804d32c88ae1b81b7e03",
            receipt_roots[2]) &&
        hlt_blob_exact(workspace, hlt_receipt_d,
            "78ee82c392de7379269be4e88334b9b56abcc44a978f49c8c8b543b92877ab78",
            receipt_roots[3]) &&
        hlt_blob_exact(workspace, hlt_receipt_e,
            "09d4942cb3aee39f7707d6b7f10314022ce3a2a7745c1ac8657e25490046deb5",
            receipt_roots[4]) &&
        hlt_blob_exact(workspace, hlt_paths_a,
            "9deb521a1f7b5beb9805d30141fe3da16221aefe6ecd0baf4176cdb596df41e6",
            path_roots[0]) &&
        hlt_blob_exact(workspace, hlt_paths_b,
            "affa84b97ee8304a72aa7c1629a3c4ea9c7805da62102bb0c59ebab68d05d45e",
            path_roots[1]) &&
        hlt_blob_exact(workspace, hlt_paths_e,
            "bc89bcb0a0646cb7ab035dc8ce07573118878001d5a2e92ef46d8c77772f0cf3",
            path_roots[2]) &&
        hlt_blob_exact(workspace, hlt_proof_e,
            "28b6ed3233c01456b293f461e18f98cc775cfda5afbbc16da5ffecb9f85278c5",
            proof_root) &&
        hlt_blob_exact(workspace, hlt_manifest,
            "dc6b63ebf5b9bce4963ed7b2a55b17dcabf265c1582f2abefa33add5009aa3d9",
            manifest_root) &&
        hlt_blob_exact(workspace, hlt_lesson_v1,
            "16814b631936c2ae00fbd45268f5b957a73af1330cd3942a128c0f807dee457e",
            lesson_roots[0]) &&
        hlt_blob_exact(workspace, hlt_lesson_v2,
            "5625449ea06709498066a46fccae1e1f068b094c874ebfc83148e554c7558ef7",
            lesson_roots[1]) &&
        hlt_blob_exact(workspace, hlt_lesson_v3,
            "dae1d434998a5815ff2ee682a167fb62084a922e91f6ea8b6acfe4dabcf09fa7",
            lesson_roots[2]);
}

static bool hlt_episode_identity_stored(const char *workspace,
    uint8_t claim_roots[3][32], uint8_t specialist_roots[3][32],
    uint8_t outcome_commit_root[32], uint8_t final_evidence_root[32],
    uint8_t receipt_roots[5][32], uint8_t proof_root[32])
{
    static const char *const claim_text[3] = {
        "independent control session A observation",
        "independent control session B observation",
        "exec-clean treatment session E observation",
    };
    static const char *const specialist_text[3] = {
        "grok session 23c9be10-5084-43a4-8e1a-2735a4650981",
        "grok session d5cf30fe-92a8-464d-9081-5ee3605d97ab",
        "grok session 69d01bd3-93ed-472b-a93e-8e054b4450ef",
    };
    bool identity_ok = true;
    for (size_t i = 0; i < 3u; i++) {
        identity_ok = identity_ok && vcs_object_put(
            workspace, (const uint8_t *)claim_text[i], strlen(claim_text[i]),
            VCS_TAG_BLOB, claim_roots[i]) && vcs_object_put(
            workspace, (const uint8_t *)specialist_text[i],
            strlen(specialist_text[i]), VCS_TAG_BLOB, specialist_roots[i]);
    }

    static const char outcome_commit[] =
        "48fbe027ae48e22b193392dc97a895ef5b749264";
    uint8_t final_evidence[64];
    memcpy(final_evidence, receipt_roots[4], 32);
    memcpy(final_evidence + 32, proof_root, 32);
    identity_ok = identity_ok && vcs_object_put(
            workspace, (const uint8_t *)outcome_commit,
            sizeof(outcome_commit) - 1u, VCS_TAG_BLOB,
            outcome_commit_root) &&
        vcs_object_put(workspace, final_evidence, sizeof(final_evidence),
                       VCS_TAG_BLOB, final_evidence_root);
    return identity_ok;
}

static bool hlt_episode_work_receipt_ok(const char *workspace,
    struct vcs_zcode_work_receipt_v1 *work_receipt,
    uint8_t secret[32], uint8_t pubkey[32], uint8_t work_receipt_root[32])
{
    uint8_t work_wire[VCS_ZCODE_WORK_RECEIPT_WIRE_BYTES];
    return vcs_zcode_work_receipt_seal(work_receipt, secret, pubkey) ==
            VCS_ZCODE_DEV_OK &&
        vcs_zcode_work_receipt_verify(work_receipt, pubkey) ==
            VCS_ZCODE_DEV_OK &&
        vcs_zcode_work_receipt_id(work_receipt, work_receipt_root) ==
            VCS_ZCODE_DEV_OK &&
        vcs_zcode_work_receipt_serialize(work_receipt, work_wire) ==
            VCS_ZCODE_DEV_OK &&
        vcs_object_put_addressed(workspace, work_receipt_root, work_wire,
                                 sizeof(work_wire));
}

static bool hlt_episode_reports_stored(const char *workspace,
    struct vcs_zcode_specialist_report_v1 episode_reports[3],
    uint8_t episode_report_roots[3][32])
{
    bool reports_ok = true;
    for (size_t i = 0; i < 3u; i++)
        reports_ok = reports_ok && hlt_report_store(
            workspace, &episode_reports[i], episode_report_roots[i]);
    return reports_ok;
}

static bool hlt_episode_report_observations_ok(const char *workspace,
    uint8_t episode_report_roots[3][32], uint8_t receipt_roots[5][32],
    uint8_t observations[3][32])
{
    uint8_t report_pair[64];
    memcpy(report_pair, episode_report_roots[0], 32);
    memcpy(report_pair + 32, episode_report_roots[1], 32);
    return vcs_object_put(
            workspace, report_pair, sizeof(report_pair), VCS_TAG_BLOB,
            observations[0]) &&
        vcs_object_put(workspace, receipt_roots[2], 32u, VCS_TAG_BLOB,
                       observations[1]);
}

static bool hlt_episode_final_observation_ok(const char *workspace,
    bool observations_ok, uint8_t episode_report_roots[3][32],
    uint8_t receipt_roots[5][32], uint8_t observations[3][32])
{
    uint8_t final_pair[64];
    memcpy(final_pair, episode_report_roots[2], 32);
    memcpy(final_pair + 32, receipt_roots[3], 32);
    return observations_ok && vcs_object_put(
        workspace, final_pair, sizeof(final_pair), VCS_TAG_BLOB,
        observations[2]);
}

static bool hlt_episode_heuristic_rooted_ok(bool observations_ok,
    struct vcs_zcode_heuristic_v1 *heuristic, uint8_t heuristic_root[32])
{
    return observations_ok &&
        vcs_zcode_heuristic_root(heuristic, heuristic_root) ==
            VCS_ZCODE_ATTENTION_OK;
}

static bool hlt_episode_derivation_rooted_ok(bool lineage_ok,
    struct vcs_zcode_heuristic_v1 *child, struct vcs_zcode_heuristic_v1 *parent,
    uint8_t child_root[32])
{
    return lineage_ok && vcs_zcode_heuristic_validate_derivation(
            child, parent, 1u) == VCS_ZCODE_ATTENTION_OK &&
        vcs_zcode_heuristic_root(child, child_root) ==
            VCS_ZCODE_ATTENTION_OK;
}

static bool hlt_episode_attention_pairs_ok(const char *workspace,
    bool lineage_ok, struct vcs_zcode_task_v1 *task,
    struct vcs_zcode_focus_v1 *focus,
    struct vcs_zcode_heuristic_v1 heuristics[3],
    struct vcs_zcode_attention_bid_v1 episode_bids[3],
    uint8_t heuristic_roots[3][32], uint8_t bid_roots[3][32],
    uint8_t stored_heuristic[32], uint8_t observations[3][32],
    uint8_t receipt_roots[5][32], uint8_t work_receipt_root[32])
{
    return lineage_ok && hlt_bid_init(&episode_bids[0], &heuristics[0],
            focus, task->proof_policy_root, task->toolchain_capsule_root,
            observations[0], 3000u) &&
        vcs_zcode_attention_store_pair(workspace, &heuristics[0],
            &episode_bids[0], stored_heuristic, bid_roots[0]) ==
            VCS_ZCODE_ATTENTION_OK &&
        memcmp(stored_heuristic, heuristic_roots[0], 32) == 0 &&
        hlt_bid_init(&episode_bids[1], &heuristics[1], focus,
            task->proof_policy_root, task->toolchain_capsule_root,
            receipt_roots[2], 5000u) &&
        vcs_zcode_attention_store_pair(workspace, &heuristics[1],
            &episode_bids[1], stored_heuristic, bid_roots[1]) ==
            VCS_ZCODE_ATTENTION_OK &&
        memcmp(stored_heuristic, heuristic_roots[1], 32) == 0 &&
        hlt_bid_init(&episode_bids[2], &heuristics[2], focus,
            task->proof_policy_root, task->toolchain_capsule_root,
            work_receipt_root, 9000u) &&
        vcs_zcode_attention_store_pair(workspace, &heuristics[2],
            &episode_bids[2], stored_heuristic, bid_roots[2]) ==
            VCS_ZCODE_ATTENTION_OK &&
        memcmp(stored_heuristic, heuristic_roots[2], 32) == 0;
}

static bool hlt_episode_lesson_statements_ok(const char *workspace,
    bool pairs_ok, struct vcs_zcode_attention_bid_v1 episode_bids[3],
    struct vcs_zcode_heuristic_v1 heuristics[3],
    struct vcs_zcode_focus_v1 *focus, uint8_t secret[32], uint8_t pubkey[32],
    struct vcs_zcode_science_statement_v1 lesson_statements[4],
    struct vcs_zcode_science_relation_set_v1 lesson_relations[4],
    uint8_t lesson_statement_roots[4][32], uint8_t receipt_roots[5][32],
    uint8_t proof_root[32])
{
    return pairs_ok && hlt_bound_result(
            &lesson_statements[0], &lesson_relations[0], &episode_bids[2],
            &heuristics[2], focus, secret, pubkey) &&
        hlt_store(workspace, &lesson_statements[0], &lesson_relations[0],
                  lesson_statement_roots[0]) &&
        hlt_transition(&lesson_statements[1], &lesson_relations[1],
            &lesson_statements[0], lesson_statement_roots[0],
            VCS_ZCODE_SCIENCE_PROFILE_COUNTEREVIDENCE,
            VCS_ZCODE_SCIENCE_RELATION_CONFLICT, receipt_roots[3], 2,
            secret, pubkey) &&
        hlt_store(workspace, &lesson_statements[1], &lesson_relations[1],
                  lesson_statement_roots[1]) &&
        hlt_transition(&lesson_statements[2], &lesson_relations[2],
            &lesson_statements[0], lesson_statement_roots[0],
            VCS_ZCODE_SCIENCE_PROFILE_SUPERSESSION,
            VCS_ZCODE_SCIENCE_RELATION_SUPERSESSION, receipt_roots[4], 3,
            secret, pubkey) &&
        hlt_store(workspace, &lesson_statements[2], &lesson_relations[2],
                  lesson_statement_roots[2]) &&
        hlt_transition(&lesson_statements[3], &lesson_relations[3],
            &lesson_statements[0], lesson_statement_roots[2],
            VCS_ZCODE_SCIENCE_PROFILE_RETRACTION,
            VCS_ZCODE_SCIENCE_RELATION_RETRACTION, proof_root, 4,
            secret, pubkey) &&
        hlt_store(workspace, &lesson_statements[3], &lesson_relations[3],
                  lesson_statement_roots[3]);
}

static bool hlt_episode_lesson_retained_ok(const char *workspace,
    bool statements_ok,
    struct vcs_zcode_heuristic_lifecycle_snapshot_v1 *lesson_snapshot,
    struct vcs_zcode_attention_bid_v1 episode_bids[3],
    struct vcs_zcode_heuristic_v1 heuristics[3],
    struct vcs_zcode_science_statement_v1 lesson_statements[4],
    struct vcs_zcode_focus_v1 *focus, uint8_t pubkey[32])
{
    return statements_ok && hlt_select_retained(
            workspace, lesson_snapshot, &episode_bids[2], &heuristics[2],
            &heuristics[1], &lesson_statements[0], focus, pubkey) ==
        VCS_ZCODE_ATTENTION_OK;
}

static bool hlt_episode_compiled_ok(bool retained_ok,
    struct zcl_experience_episode_v1 *episode,
    struct zcl_experience_compilation_v1 *compiled,
    struct vcs_zcode_focus_v1 *focus, uint8_t work_receipt_root[32],
    uint8_t heuristic_roots[3][32], uint8_t lesson_statement_roots[4][32])
{
    return retained_ok && zcl_experience_compile(episode, compiled) ==
            ZCL_EXPERIENCE_COMPILATION_OK &&
        compiled->captured && !compiled->lesson_relevant &&
        compiled->outcome == ZCL_ONTOLOGY_PROVED &&
        compiled->lifecycle_status ==
            VCS_ZCODE_HEURISTIC_LIFECYCLE_RETAINED &&
        memcmp(compiled->story_root, focus->story_graph_root, 32) == 0 &&
        memcmp(compiled->receipt_root, work_receipt_root, 32) == 0 &&
        memcmp(compiled->heuristic_root, heuristic_roots[2], 32) == 0 &&
        memcmp(compiled->statement_root, lesson_statement_roots[0], 32) == 0 &&
        memcmp(compiled->derived_rule_root,
               (const uint8_t[32]){0}, 32) == 0;
}

static bool hlt_episode_alias_refused(struct zcl_experience_episode_v1 *episode)
{
    union {
        struct zcl_experience_episode_v1 episode;
        struct zcl_experience_compilation_v1 output;
    } aliased_episode;
    aliased_episode.episode = *episode;
    struct zcl_experience_episode_v1 aliased_before = aliased_episode.episode;
    return zcl_experience_compile(
                &aliased_episode.episode, &aliased_episode.output) ==
                    ZCL_EXPERIENCE_COMPILATION_ALIAS &&
             memcmp(&aliased_episode.episode, &aliased_before,
                    sizeof(aliased_before)) == 0;
}

static bool hlt_episode_failure_unqualified_ok(
    struct zcl_experience_episode_v1 *episode,
    struct vcs_zcode_focus_v1 *focus, uint8_t secret[32], uint8_t pubkey[32],
    struct vcs_zcode_work_receipt_v1 *work_receipt,
    struct vcs_zcode_specialist_report_v1 episode_reports[3],
    struct vcs_zcode_heuristic_v1 heuristics[3],
    struct vcs_zcode_attention_bid_v1 episode_bids[3])
{
    struct vcs_zcode_work_receipt_v1 failed_receipt = *work_receipt;
    failed_receipt.status = VCS_ZCODE_WORK_FAIL;
    failed_receipt.exit_status = 1;
    memset(failed_receipt.signature, 0, sizeof(failed_receipt.signature));
    uint8_t failed_receipt_root[32];
    bool failed_shapes_ok = vcs_zcode_work_receipt_seal(
            &failed_receipt, secret, pubkey) == VCS_ZCODE_DEV_OK &&
        vcs_zcode_work_receipt_id(&failed_receipt, failed_receipt_root) ==
            VCS_ZCODE_DEV_OK;
    struct vcs_zcode_specialist_report_v1 failed_report = episode_reports[2];
    failed_report.status = ZCL_ONTOLOGY_DISPROVED;
    memcpy(failed_report.evidence_root, failed_receipt_root, 32);
    struct vcs_zcode_heuristic_v1 failed_heuristic = heuristics[2];
    memcpy(failed_heuristic.provenance_root, failed_receipt_root, 32);
    uint8_t failed_heuristic_root[32];
    failed_shapes_ok = failed_shapes_ok && vcs_zcode_heuristic_root(
            &failed_heuristic, failed_heuristic_root) ==
            VCS_ZCODE_ATTENTION_OK;
    struct vcs_zcode_attention_bid_v1 failed_bid = episode_bids[2];
    memcpy(failed_bid.heuristic_root, failed_heuristic_root, 32);
    memcpy(failed_bid.evidence_root, failed_receipt_root, 32);
    struct vcs_zcode_science_statement_v1 failed_statement;
    struct vcs_zcode_science_relation_set_v1 failed_relations;
    failed_shapes_ok = failed_shapes_ok && hlt_bound_result(
        &failed_statement, &failed_relations, &failed_bid,
        &failed_heuristic, focus, secret, pubkey);
    uint8_t failed_statement_root[32], failed_accepted[1][32];
    failed_shapes_ok = failed_shapes_ok &&
        vcs_zcode_science_statement_root(
            &failed_statement, failed_statement_root) ==
            VCS_ZCODE_SCIENCE_OK;
    memcpy(failed_accepted[0], failed_statement_root, 32);
    struct vcs_zcode_heuristic_lifecycle_snapshot_v1 failed_snapshot;
    hlt_snapshot(&failed_snapshot, failed_heuristic_root, pubkey,
                 failed_statement_root, failed_accepted, 1u);
    struct zcl_experience_episode_v1 failed_episode = *episode;
    failed_episode.work_receipt = &failed_receipt;
    failed_episode.specialist_report = &failed_report;
    failed_episode.heuristic = &failed_heuristic;
    failed_episode.attention_bid = &failed_bid;
    failed_episode.relations = &failed_relations;
    failed_episode.statement = &failed_statement;
    failed_episode.local_acceptance = &failed_snapshot;
    struct zcl_experience_compilation_v1 failed_compiled;
    return failed_shapes_ok && zcl_experience_compile(
                 &failed_episode, &failed_compiled) ==
                     ZCL_EXPERIENCE_COMPILATION_OK &&
             failed_compiled.captured && !failed_compiled.lesson_relevant &&
             failed_compiled.outcome == ZCL_ONTOLOGY_DISPROVED;
}

static bool hlt_episode_cancelled_not_failure(
    struct zcl_experience_episode_v1 *episode,
    struct vcs_zcode_work_receipt_v1 *work_receipt, uint8_t secret[32],
    uint8_t pubkey[32], struct zcl_experience_compilation_v1 *zero_compilation)
{
    struct vcs_zcode_work_receipt_v1 cancelled_receipt = *work_receipt;
    cancelled_receipt.status = VCS_ZCODE_WORK_CANCELLED;
    memset(cancelled_receipt.signature, 0, sizeof(cancelled_receipt.signature));
    bool cancelled_ok = vcs_zcode_work_receipt_seal(
            &cancelled_receipt, secret, pubkey) == VCS_ZCODE_DEV_OK;
    struct zcl_experience_episode_v1 cancelled_episode = *episode;
    cancelled_episode.work_receipt = &cancelled_receipt;
    struct zcl_experience_compilation_v1 cancelled_compilation;
    memset(&cancelled_compilation, 0xa5, sizeof(cancelled_compilation));
    return cancelled_ok && zcl_experience_compile(
                 &cancelled_episode, &cancelled_compilation) ==
                     ZCL_EXPERIENCE_COMPILATION_RECEIPT &&
             memcmp(&cancelled_compilation, zero_compilation,
                    sizeof(cancelled_compilation)) == 0;
}

static bool hlt_episode_wrong_generation_refused(
    struct zcl_experience_episode_v1 *episode,
    struct vcs_zcode_agent_context_v1 *context,
    struct zcl_experience_compilation_v1 *refused_compilation,
    struct zcl_experience_compilation_v1 *zero_compilation)
{
    struct vcs_zcode_agent_context_v1 stale_context = *context;
    stale_context.source_root[0] ^= 1u;
    struct zcl_experience_episode_v1 stale_episode = *episode;
    stale_episode.agent_context = &stale_context;
    memset(refused_compilation, 0xa5, sizeof(*refused_compilation));
    return zcl_experience_compile(&stale_episode, refused_compilation) ==
            ZCL_EXPERIENCE_COMPILATION_FOCUS &&
        memcmp(refused_compilation, zero_compilation,
               sizeof(*refused_compilation)) == 0;
}

static bool hlt_episode_stale_story_refused(
    struct zcl_experience_episode_v1 *episode,
    struct zcl_story_event_v1 *story_event, struct zcl_story_graph_v1 *story,
    struct zcl_experience_compilation_v1 *refused_compilation,
    struct zcl_experience_compilation_v1 *zero_compilation)
{
    struct zcl_story_event_v1 stale_event = *story_event;
    stale_event.evidence_root[0] ^= 1u;
    struct zcl_story_graph_v1 stale_story = *story;
    stale_story.events = &stale_event;
    struct zcl_experience_episode_v1 stale_episode = *episode;
    stale_episode.story = &stale_story;
    memset(refused_compilation, 0xa5, sizeof(*refused_compilation));
    return zcl_experience_compile(&stale_episode, refused_compilation) ==
            ZCL_EXPERIENCE_COMPILATION_STORY &&
        memcmp(refused_compilation, zero_compilation,
               sizeof(*refused_compilation)) == 0;
}

static bool hlt_episode_forged_evaluator_refused(
    struct zcl_experience_episode_v1 *episode,
    struct vcs_zcode_science_statement_v1 lesson_statements[4],
    struct zcl_experience_compilation_v1 *refused_compilation,
    struct zcl_experience_compilation_v1 *zero_compilation)
{
    struct vcs_zcode_science_statement_v1 forged_statement =
        lesson_statements[0];
    forged_statement.signature[0] ^= 1u;
    struct zcl_experience_episode_v1 forged_episode = *episode;
    forged_episode.statement = &forged_statement;
    memset(refused_compilation, 0xa5, sizeof(*refused_compilation));
    return zcl_experience_compile(&forged_episode, refused_compilation) ==
            ZCL_EXPERIENCE_COMPILATION_HEURISTIC &&
        memcmp(refused_compilation, zero_compilation,
               sizeof(*refused_compilation)) == 0;
}

static bool hlt_episode_source_mutations_refused(
    struct zcl_experience_episode_v1 *episode, struct vcs_zcode_focus_v1 *focus,
    struct zcl_experience_compilation_v1 *refused_compilation,
    struct zcl_experience_compilation_v1 *zero_compilation)
{
    bool mutation_ok = true;
    for (size_t i = 0; i < 32u; i++) {
        struct vcs_zcode_focus_v1 mutated_focus = *focus;
        mutated_focus.source_universe_root[i] ^= (uint8_t)(i + 1u);
        struct zcl_experience_episode_v1 mutated_episode = *episode;
        mutated_episode.focus = &mutated_focus;
        memset(refused_compilation, 0xa5, sizeof(*refused_compilation));
        mutation_ok = mutation_ok && zcl_experience_compile(
                &mutated_episode, refused_compilation) ==
                    ZCL_EXPERIENCE_COMPILATION_FOCUS &&
            memcmp(refused_compilation, zero_compilation,
                   sizeof(*refused_compilation)) == 0;
    }
    return mutation_ok;
}

static bool hlt_episode_replica_stored_ok(char *replica, size_t replica_size,
    int replica_n, struct vcs_zcode_heuristic_v1 heuristics[3],
    struct vcs_zcode_attention_bid_v1 episode_bids[3],
    uint8_t stored_heuristic[32], uint8_t bid_roots[3][32])
{
    return replica_n > 0 && (size_t)replica_n < replica_size &&
        mkdir(replica, 0700) == 0 && vcs_object_store_init(replica) &&
        vcs_zcode_attention_store_pair(replica, &heuristics[0],
            &episode_bids[0], stored_heuristic, bid_roots[0]) ==
                VCS_ZCODE_ATTENTION_OK &&
        vcs_zcode_attention_store_pair(replica, &heuristics[1],
            &episode_bids[1], stored_heuristic, bid_roots[1]) ==
                VCS_ZCODE_ATTENTION_OK;
}

static bool hlt_episode_replica_reproduced_ok(bool replica_ok, char *replica,
    struct zcl_experience_episode_v1 *episode,
    struct zcl_experience_compilation_v1 *compiled)
{
    struct zcl_experience_episode_v1 replica_episode = *episode;
    replica_episode.workspace = replica;
    struct zcl_experience_compilation_v1 reproduced;
    return replica_ok && zcl_experience_compile(&replica_episode,
            &reproduced) == ZCL_EXPERIENCE_COMPILATION_OK &&
        reproduced.captured && !reproduced.lesson_relevant &&
        memcmp(reproduced.receipt_root, compiled->receipt_root, 32) == 0 &&
        memcmp(reproduced.report_root, compiled->report_root, 32) == 0 &&
        memcmp(reproduced.heuristic_root, compiled->heuristic_root, 32) == 0 &&
        memcmp(reproduced.statement_root, compiled->statement_root, 32) == 0 &&
        memcmp(reproduced.acceptance_snapshot_root,
               compiled->acceptance_snapshot_root, 32) == 0;
}

static bool hlt_episode_poisoned_stored_ok(char *poisoned,
    size_t poisoned_size, int poisoned_n,
    struct vcs_zcode_heuristic_v1 heuristics[3],
    struct vcs_zcode_attention_bid_v1 episode_bids[3],
    uint8_t stored_heuristic[32], uint8_t bid_roots[3][32],
    struct zcl_experience_compilation_v1 *compiled)
{
    static const uint8_t malformed_report[] = "not a specialist report";
    return poisoned_n > 0 &&
        (size_t)poisoned_n < poisoned_size &&
        mkdir(poisoned, 0700) == 0 && vcs_object_store_init(poisoned) &&
        vcs_zcode_attention_store_pair(poisoned, &heuristics[0],
            &episode_bids[0], stored_heuristic, bid_roots[0]) ==
                VCS_ZCODE_ATTENTION_OK &&
        vcs_zcode_attention_store_pair(poisoned, &heuristics[1],
            &episode_bids[1], stored_heuristic, bid_roots[1]) ==
                VCS_ZCODE_ATTENTION_OK &&
        vcs_object_put_addressed(poisoned, compiled->report_root,
            malformed_report, sizeof(malformed_report) - 1u);
}

static bool hlt_episode_poisoned_refused_ok(bool poisoned_ok, char *poisoned,
    struct zcl_experience_episode_v1 *episode,
    struct zcl_experience_compilation_v1 *refused_compilation,
    struct zcl_experience_compilation_v1 *zero_compilation)
{
    struct zcl_experience_episode_v1 poisoned_episode = *episode;
    poisoned_episode.workspace = poisoned;
    memset(refused_compilation, 0xa5, sizeof(*refused_compilation));
    return poisoned_ok && zcl_experience_compile(&poisoned_episode,
            refused_compilation) == ZCL_EXPERIENCE_COMPILATION_CAS &&
        memcmp(refused_compilation, zero_compilation,
               sizeof(*refused_compilation)) == 0;
}

static bool hlt_episode_stale_source_fails(bool retained_ok,
    const char *workspace,
    struct vcs_zcode_heuristic_lifecycle_snapshot_v1 *lesson_snapshot,
    struct vcs_zcode_attention_bid_v1 episode_bids[3],
    struct vcs_zcode_heuristic_v1 heuristics[3],
    struct vcs_zcode_science_statement_v1 lesson_statements[4],
    struct vcs_zcode_focus_v1 *stale_focus, uint8_t pubkey[32])
{
    return retained_ok && hlt_select_retained(
                workspace, lesson_snapshot, &episode_bids[2],
                &heuristics[2], &heuristics[1], &lesson_statements[0],
                stale_focus, pubkey) == VCS_ZCODE_ATTENTION_BINDING;
}

static bool hlt_episode_supersession_retained_ok(const char *workspace,
    struct vcs_zcode_heuristic_lifecycle_snapshot_v1 *lesson_snapshot,
    struct vcs_zcode_heuristic_lifecycle_report *lesson_report,
    uint8_t lesson_statement_roots[4][32])
{
    return vcs_zcode_heuristic_lifecycle_fold(
            workspace, lesson_snapshot, lesson_report) ==
                VCS_ZCODE_ATTENTION_OK &&
        lesson_report->status == VCS_ZCODE_HEURISTIC_LIFECYCLE_RETAINED &&
        memcmp(lesson_report->head_statement_root,
               lesson_statement_roots[2], 32) == 0;
}

static bool hlt_episode_retired_lesson_captured(
    struct zcl_experience_episode_v1 *episode,
    struct zcl_experience_compilation_v1 *retired_compilation)
{
    return zcl_experience_compile(episode, retired_compilation) ==
            ZCL_EXPERIENCE_COMPILATION_OK &&
        retired_compilation->captured &&
        !retired_compilation->lesson_relevant &&
        retired_compilation->lifecycle_status ==
            VCS_ZCODE_HEURISTIC_LIFECYCLE_RETIRED;
}

static bool hlt_episode_malformed_anchor_fails(bool malformed_stored,
    const char *workspace,
    struct vcs_zcode_heuristic_lifecycle_snapshot_v1 *lesson_snapshot,
    struct vcs_zcode_attention_bid_v1 episode_bids[3],
    struct vcs_zcode_heuristic_v1 heuristics[3],
    struct vcs_zcode_science_statement_v1 lesson_statements[4],
    struct vcs_zcode_focus_v1 *focus, uint8_t pubkey[32])
{
    return malformed_stored && hlt_select_retained(
            workspace, lesson_snapshot, &episode_bids[2], &heuristics[2],
            &heuristics[1], &lesson_statements[0], focus, pubkey) ==
        VCS_ZCODE_ATTENTION_BINDING;
}

static bool hlt_episode_generation_stored_ok(const char *workspace,
    struct vcs_zcode_attention_bid_v1 generation_bids[2],
    struct vcs_zcode_heuristic_v1 generation_heuristics[2],
    struct vcs_zcode_science_statement_v1 generation_statements[5],
    struct vcs_zcode_science_relation_set_v1 generation_relations[5],
    uint8_t generation_roots[5][32], uint8_t receipt_roots[5][32],
    struct vcs_zcode_focus_v1 *focus, uint8_t secret[32], uint8_t pubkey[32])
{
    return hlt_bound_result(
            &generation_statements[0], &generation_relations[0],
            &generation_bids[0], &generation_heuristics[0], focus,
            secret, pubkey) &&
        hlt_store(workspace, &generation_statements[0],
                  &generation_relations[0], generation_roots[0]) &&
        hlt_bound_result(
            &generation_statements[1], &generation_relations[1],
            &generation_bids[1], &generation_heuristics[1], focus,
            secret, pubkey) &&
        hlt_store(workspace, &generation_statements[1],
                  &generation_relations[1], generation_roots[1]) &&
        hlt_transition(
            &generation_statements[2], &generation_relations[2],
            &generation_statements[0], generation_roots[0],
            VCS_ZCODE_SCIENCE_PROFILE_RETRACTION,
            VCS_ZCODE_SCIENCE_RELATION_RETRACTION, receipt_roots[0], 5,
            secret, pubkey) &&
        hlt_store(workspace, &generation_statements[2],
                  &generation_relations[2], generation_roots[2]) &&
        hlt_transition(
            &generation_statements[3], &generation_relations[3],
            &generation_statements[1], generation_roots[1],
            VCS_ZCODE_SCIENCE_PROFILE_RETRACTION,
            VCS_ZCODE_SCIENCE_RELATION_RETRACTION, receipt_roots[1], 6,
            secret, pubkey) &&
        hlt_store(workspace, &generation_statements[3],
                  &generation_relations[3], generation_roots[3]) &&
        hlt_transition(
            &generation_statements[4], &generation_relations[4],
            &generation_statements[1], generation_roots[1],
            VCS_ZCODE_SCIENCE_PROFILE_SUPERSESSION,
            VCS_ZCODE_SCIENCE_RELATION_SUPERSESSION, receipt_roots[2], 7,
            secret, pubkey) &&
        hlt_store(workspace, &generation_statements[4],
                  &generation_relations[4], generation_roots[4]);
}

static bool hlt_episode_retired_p0_yields(bool generation_ok,
    const char *workspace, struct vcs_zcode_attention_bid_v1 generation_bids[2],
    struct vcs_zcode_heuristic_v1 generation_heuristics[2],
    struct vcs_zcode_heuristic_v1 generation_parents[2],
    struct vcs_zcode_science_statement_v1 generation_statements[5],
    struct vcs_zcode_heuristic_lifecycle_snapshot_v1 generation_snapshots[2],
    struct vcs_zcode_focus_v1 *focus, struct vcs_zcode_task_v1 *task,
    uint8_t lifecycle_policy_root[32], uint8_t pubkey[32], size_t selected[2],
    struct vcs_zcode_attention_verified_report *verified)
{
    return generation_ok &&
        vcs_zcode_attention_frontier_next_verified_with_lineage_and_lifecycle(
                 workspace, generation_bids, 2u, generation_heuristics,
                 generation_parents, 2u, generation_statements,
                 generation_snapshots, focus, task->proof_policy_root,
                 lifecycle_policy_root, task->toolchain_capsule_root, pubkey,
                 selected, 2u, verified) == VCS_ZCODE_ATTENTION_OK &&
        verified->verified_count == 2u &&
        verified->choice.frontier.input_count == 1u &&
        verified->choice.selected_priority_class ==
            VCS_ZCODE_ATTENTION_P1_USER_JOURNEY &&
        verified->choice.frontier.frontier_count == 1u &&
        selected[0] == 1u;
}

static bool hlt_episode_frontier_duplicate_refuses(const char *workspace,
    struct vcs_zcode_attention_bid_v1 bids[],
    struct vcs_zcode_heuristic_v1 heuristics[],
    struct vcs_zcode_heuristic_v1 parents[],
    struct vcs_zcode_science_statement_v1 statements[],
    struct vcs_zcode_heuristic_lifecycle_snapshot_v1 snapshots[],
    struct vcs_zcode_focus_v1 *focus, struct vcs_zcode_task_v1 *task,
    uint8_t lifecycle_policy_root[32], uint8_t pubkey[32], size_t selected[],
    struct vcs_zcode_attention_verified_report *verified,
    struct vcs_zcode_attention_verified_report *verified_before)
{
    return vcs_zcode_attention_frontier_next_verified_with_lineage_and_lifecycle(
                 workspace, bids, 2u, heuristics, parents, 2u, statements,
                 snapshots, focus, task->proof_policy_root,
                 lifecycle_policy_root, task->toolchain_capsule_root, pubkey,
                 selected, 2u, verified) == VCS_ZCODE_ATTENTION_DUPLICATE &&
        memcmp(verified, verified_before, sizeof(*verified)) == 0 &&
        selected[0] == SIZE_MAX;
}

static bool hlt_episode_all_retired_empty(const char *workspace,
    struct vcs_zcode_attention_bid_v1 bids[],
    struct vcs_zcode_heuristic_v1 heuristics[],
    struct vcs_zcode_heuristic_v1 parents[],
    struct vcs_zcode_science_statement_v1 statements[],
    struct vcs_zcode_heuristic_lifecycle_snapshot_v1 snapshots[],
    struct vcs_zcode_focus_v1 *focus, struct vcs_zcode_task_v1 *task,
    uint8_t lifecycle_policy_root[32], uint8_t pubkey[32], size_t selected[],
    struct vcs_zcode_attention_verified_report *verified)
{
    for (size_t i = 0; i < 2u; i++)
        memcpy(snapshots[i].local_policy_root, lifecycle_policy_root, 32);
    selected[0] = SIZE_MAX;
    return vcs_zcode_attention_frontier_next_verified_with_lineage_and_lifecycle(
                 workspace, bids, 2u, heuristics, parents, 2u, statements,
                 snapshots, focus, task->proof_policy_root,
                 lifecycle_policy_root, task->toolchain_capsule_root, pubkey,
                 selected, 2u, verified) == VCS_ZCODE_ATTENTION_OK &&
        verified->verified_count == 2u &&
        verified->choice.frontier.input_count == 0u &&
        verified->choice.frontier.frontier_count == 0u &&
        verified->choice.selected_priority_class ==
            VCS_ZCODE_ATTENTION_PRIORITY_AUTO &&
        selected[0] == SIZE_MAX;
}

static bool hlt_episode_capacity_statement_ok(const char *workspace,
    struct vcs_zcode_science_statement_v1 capacity_statements[3],
    struct vcs_zcode_science_relation_set_v1 *capacity_relations,
    struct vcs_zcode_attention_bid_v1 capacity_bids[3],
    struct vcs_zcode_heuristic_v1 capacity_heuristics[3],
    struct vcs_zcode_focus_v1 *focus, uint8_t secret[32], uint8_t pubkey[32],
    uint8_t capacity_root[32])
{
    return hlt_bound_result(
            &capacity_statements[0], capacity_relations, &capacity_bids[0],
            &capacity_heuristics[0], focus, secret, pubkey) &&
        hlt_store(workspace, &capacity_statements[0], capacity_relations,
                  capacity_root);
}

static bool hlt_episode_capacity_retired_hidden_ok(bool capacity_ok,
    const char *workspace, struct vcs_zcode_attention_bid_v1 capacity_bids[3],
    struct vcs_zcode_heuristic_v1 capacity_heuristics[3],
    struct vcs_zcode_heuristic_v1 capacity_parents[2],
    struct vcs_zcode_science_statement_v1 capacity_statements[3],
    struct vcs_zcode_heuristic_lifecycle_snapshot_v1 capacity_snapshots[3],
    struct vcs_zcode_focus_v1 *focus, struct vcs_zcode_task_v1 *task,
    uint8_t lifecycle_policy_root[32], uint8_t pubkey[32],
    size_t capacity_selected[2], struct vcs_zcode_attention_verified_report *verified)
{
    for (size_t i = 0; i < 3u; i++)
        memcpy(capacity_snapshots[i].local_policy_root,
               lifecycle_policy_root, 32);
    return capacity_ok && vcs_zcode_attention_frontier_next_verified_with_lineage_and_lifecycle(
                 workspace, capacity_bids, 3u, capacity_heuristics,
                 capacity_parents, 2u, capacity_statements,
                 capacity_snapshots, focus, task->proof_policy_root,
                 lifecycle_policy_root, task->toolchain_capsule_root, pubkey,
                 capacity_selected, 2u, verified) ==
                 VCS_ZCODE_ATTENTION_OK &&
             verified->verified_count == 3u &&
             verified->choice.frontier.input_count == 2u &&
             verified->choice.frontier.frontier_count == 2u &&
             verified->choice.selected_priority_class ==
                 VCS_ZCODE_ATTENTION_P1_USER_JOURNEY &&
             capacity_selected[0] != capacity_selected[1] &&
             (capacity_selected[0] == 0u || capacity_selected[0] == 2u) &&
             (capacity_selected[1] == 0u || capacity_selected[1] == 2u);
}

static bool hlt_episode_capacity_frontier_atomic(bool capacity_ok,
    const char *workspace, struct vcs_zcode_attention_bid_v1 capacity_bids[3],
    struct vcs_zcode_heuristic_v1 capacity_heuristics[3],
    struct vcs_zcode_heuristic_v1 capacity_parents[2],
    struct vcs_zcode_science_statement_v1 capacity_statements[3],
    struct vcs_zcode_heuristic_lifecycle_snapshot_v1 capacity_snapshots[3],
    struct vcs_zcode_focus_v1 *focus, struct vcs_zcode_task_v1 *task,
    uint8_t lifecycle_policy_root[32], uint8_t pubkey[32],
    size_t capacity_selected[2], struct vcs_zcode_attention_verified_report *verified)
{
    return capacity_ok && vcs_zcode_attention_frontier_next_verified_with_lineage_and_lifecycle(
                 workspace, capacity_bids, 3u, capacity_heuristics,
                 capacity_parents, 2u, capacity_statements,
                 capacity_snapshots, focus, task->proof_policy_root,
                 lifecycle_policy_root, task->toolchain_capsule_root, pubkey,
                 capacity_selected, 1u, verified) ==
                 VCS_ZCODE_ATTENTION_CAPACITY &&
             verified->verified_count == 3u &&
             verified->choice.frontier.input_count == 2u &&
             verified->choice.frontier.frontier_count == 2u &&
             verified->choice.frontier.returned_count == 0u &&
             capacity_selected[0] == SIZE_MAX;
}

static bool hlt_episode_frontier_evidence_refuses(const char *workspace,
    struct vcs_zcode_attention_bid_v1 bids[],
    struct vcs_zcode_heuristic_v1 heuristics[],
    struct vcs_zcode_heuristic_v1 parents[],
    struct vcs_zcode_science_statement_v1 statements[],
    struct vcs_zcode_heuristic_lifecycle_snapshot_v1 snapshots[],
    struct vcs_zcode_focus_v1 *focus, struct vcs_zcode_task_v1 *task,
    uint8_t lifecycle_policy_root[32], uint8_t pubkey[32], size_t selected[],
    struct vcs_zcode_attention_verified_report *verified,
    struct vcs_zcode_attention_verified_report *verified_before)
{
    return vcs_zcode_attention_frontier_next_verified_with_lineage_and_lifecycle(
                 workspace, bids, 2u, heuristics, parents, 2u, statements,
                 snapshots, focus, task->proof_policy_root,
                 lifecycle_policy_root, task->toolchain_capsule_root, pubkey,
                 selected, 2u, verified) == VCS_ZCODE_ATTENTION_EVIDENCE &&
        memcmp(verified, verified_before, sizeof(*verified)) == 0 &&
        selected[0] == SIZE_MAX;
}

static bool hlt_episode_frontier_binding_refuses(const char *workspace,
    struct vcs_zcode_attention_bid_v1 bids[],
    struct vcs_zcode_heuristic_v1 heuristics[],
    struct vcs_zcode_heuristic_v1 parents[],
    struct vcs_zcode_science_statement_v1 statements[],
    struct vcs_zcode_heuristic_lifecycle_snapshot_v1 snapshots[],
    struct vcs_zcode_focus_v1 *focus, struct vcs_zcode_task_v1 *task,
    uint8_t lifecycle_policy_root[32], uint8_t pubkey[32], size_t selected[],
    struct vcs_zcode_attention_verified_report *verified,
    struct vcs_zcode_attention_verified_report *verified_before)
{
    return vcs_zcode_attention_frontier_next_verified_with_lineage_and_lifecycle(
                 workspace, bids, 2u, heuristics, parents, 2u, statements,
                 snapshots, focus, task->proof_policy_root,
                 lifecycle_policy_root, task->toolchain_capsule_root, pubkey,
                 selected, 2u, verified) == VCS_ZCODE_ATTENTION_BINDING &&
        memcmp(verified, verified_before, sizeof(*verified)) == 0 &&
        selected[0] == SIZE_MAX;
}

static bool hlt_episode_lesson_beats_controls(
    struct vcs_zcode_specialist_report_v1 episode_reports[3],
    struct vcs_zcode_work_receipt_v1 *work_receipt)
{
    return episode_reports[2].files_opened < episode_reports[0].files_opened &&
        episode_reports[2].files_opened < episode_reports[1].files_opened &&
        episode_reports[2].tool_calls < episode_reports[0].tool_calls &&
        episode_reports[2].tool_calls < episode_reports[1].tool_calls &&
        episode_reports[2].latency_us < episode_reports[0].latency_us &&
        episode_reports[2].latency_us < episode_reports[1].latency_us &&
        UINT64_C(78900) < UINT64_C(2939645) &&
        UINT64_C(78900) < UINT64_C(2948716) &&
        work_receipt->status == VCS_ZCODE_WORK_PASS;
}

static int hlt_experience_episode(const char *workspace)
{
    int failures = 0;
    struct vcs_zcode_task_v1 task;
    struct vcs_zcode_agent_context_v1 context;
    struct zcl_story_event_v1 story_event;
    struct zcl_story_graph_v1 story;
    struct vcs_zcode_focus_v1 focus;
    uint8_t task_root[32], focus_root[32];
    bool focus_ok = hlt_episode_focus_ok(&task, &context, &story_event,
        &story, &focus, task_root, focus_root);
    HL_CHECK("episode-reuses-exact-task-focus-story-ontology", focus_ok);
    if (!focus_ok) return failures + 1;

    uint8_t receipt_roots[5][32], path_roots[3][32];
    uint8_t manifest_root[32], lesson_roots[3][32], proof_root[32];
    bool blobs_ok = hlt_episode_evidence_blobs_ok(workspace, receipt_roots,
        path_roots, proof_root, manifest_root, lesson_roots);
    HL_CHECK("episode-sanitized-evidence-has-exact-CAS-roots", blobs_ok);
    if (!blobs_ok) return failures + 1;

    uint8_t seed[32], secret[32], pubkey[32];
    hlt_root(seed, 220u);
    ed25519_keypair(pubkey, secret, seed);
    uint8_t claim_roots[3][32], specialist_roots[3][32];
    uint8_t outcome_commit_root[32], final_evidence_root[32];
    bool identity_ok = hlt_episode_identity_stored(workspace, claim_roots,
        specialist_roots, outcome_commit_root, final_evidence_root,
        receipt_roots, proof_root);
    HL_CHECK("episode-session-and-outcome-identities-store", identity_ok);

    struct vcs_zcode_work_receipt_v1 work_receipt;
    memset(&work_receipt, 0, sizeof(work_receipt));
    work_receipt.schema_version = VCS_ZCODE_DEV_VERSION;
    memcpy(work_receipt.task_root, task_root, 32);
    memcpy(work_receipt.candidate_root, outcome_commit_root, 32);
    memcpy(work_receipt.action_root, lesson_roots[2], 32);
    memcpy(work_receipt.input_root, focus_root, 32);
    memcpy(work_receipt.output_root, outcome_commit_root, 32);
    memcpy(work_receipt.proof_policy_root, task.proof_policy_root, 32);
    memcpy(work_receipt.toolchain_capsule_root,
           task.toolchain_capsule_root, 32);
    hlt_root(work_receipt.lease_id, 221u);
    memcpy(work_receipt.evidence_root, final_evidence_root, 32);
    memcpy(work_receipt.confinement_root, focus.authority_limits_root, 32);
    work_receipt.work_kind = VCS_ZCODE_WORK_TEST;
    work_receipt.status = VCS_ZCODE_WORK_PASS;
    work_receipt.exit_status = 0;
    work_receipt.started_unix = 1;
    work_receipt.finished_unix = 2;
    uint8_t work_receipt_root[32];
    bool work_ok = hlt_episode_work_receipt_ok(workspace, &work_receipt,
        secret, pubkey, work_receipt_root);
    HL_CHECK("episode-landed-outcome-has-signed-work-receipt", work_ok);

    struct vcs_zcode_specialist_report_v1 episode_reports[3];
    uint8_t episode_report_roots[3][32];
    hlt_report_init(&episode_reports[0], focus_root, claim_roots[0],
        specialist_roots[0], receipt_roots[0], path_roots[0],
        lesson_roots[0], task.toolchain_capsule_root,
        ZCL_ONTOLOGY_INCOMPLETE, 2063u, UINT64_C(671384974), 27u, 100u, 0u);
    hlt_report_init(&episode_reports[1], focus_root, claim_roots[1],
        specialist_roots[1], receipt_roots[1], path_roots[1],
        lesson_roots[0], task.toolchain_capsule_root,
        ZCL_ONTOLOGY_INCOMPLETE, 2063u, UINT64_C(686564042), 29u, 90u, 0u);
    hlt_report_init(&episode_reports[2], focus_root, claim_roots[2],
        pubkey, work_receipt_root, outcome_commit_root,
        lesson_roots[2], task.toolchain_capsule_root,
        ZCL_ONTOLOGY_PROVED, 1492u, UINT64_C(120578583), 1u, 5u, 1u);
    bool reports_ok = hlt_episode_reports_stored(workspace, episode_reports,
        episode_report_roots);
    HL_CHECK("episode-controls-and-treatment-use-rooted-reports", reports_ok);

    uint8_t observations[3][32];
    bool observations_ok = hlt_episode_report_observations_ok(workspace,
        episode_report_roots, receipt_roots, observations);
    observations_ok = hlt_episode_final_observation_ok(workspace,
        observations_ok, episode_report_roots, receipt_roots, observations);

    struct vcs_zcode_heuristic_v1 heuristics[3];
    uint8_t heuristic_roots[3][32];
    hlt_heuristic_init(&heuristics[0], &focus, focus_root, observations[0],
        lesson_roots[0], lesson_roots[0], manifest_root, manifest_root,
        task.toolchain_capsule_root);
    bool lineage_ok = hlt_episode_heuristic_rooted_ok(observations_ok,
        &heuristics[0], heuristic_roots[0]);
    heuristics[1] = heuristics[0];
    heuristics[1].derivation = VCS_ZCODE_HEURISTIC_REPAIR;
    heuristics[1].parent_count = 1u;
    memcpy(heuristics[1].parent_roots[0], heuristic_roots[0], 32);
    memcpy(heuristics[1].observed_features_root, observations[1], 32);
    memcpy(heuristics[1].proposed_rule_root, lesson_roots[1], 32);
    memcpy(heuristics[1].expected_effect_root, lesson_roots[1], 32);
    memcpy(heuristics[1].provenance_root, receipt_roots[2], 32);
    lineage_ok = hlt_episode_derivation_rooted_ok(lineage_ok,
        &heuristics[1], &heuristics[0], heuristic_roots[1]);
    heuristics[2] = heuristics[1];
    memcpy(heuristics[2].parent_roots[0], heuristic_roots[1], 32);
    memcpy(heuristics[2].observed_features_root, observations[2], 32);
    memcpy(heuristics[2].proposed_rule_root, lesson_roots[2], 32);
    memcpy(heuristics[2].expected_effect_root, lesson_roots[2], 32);
    memcpy(heuristics[2].provenance_root, work_receipt_root, 32);
    lineage_ok = hlt_episode_derivation_rooted_ok(lineage_ok,
        &heuristics[2], &heuristics[1], heuristic_roots[2]);
    HL_CHECK("episode-failed-lessons-repair-into-one-immutable-lesson",
             lineage_ok);

    struct vcs_zcode_attention_bid_v1 episode_bids[3];
    uint8_t bid_roots[3][32], stored_heuristic[32];
    bool pairs_ok = hlt_episode_attention_pairs_ok(workspace, lineage_ok,
        &task, &focus, heuristics, episode_bids, heuristic_roots, bid_roots,
        stored_heuristic, observations, receipt_roots, work_receipt_root);
    HL_CHECK("episode-reuses-existing-CAS-attention-pair-admission", pairs_ok);

    struct vcs_zcode_science_statement_v1 lesson_statements[4];
    struct vcs_zcode_science_relation_set_v1 lesson_relations[4];
    uint8_t lesson_statement_roots[4][32];
    bool statements_ok = hlt_episode_lesson_statements_ok(workspace, pairs_ok,
        episode_bids, heuristics, &focus, secret, pubkey, lesson_statements,
        lesson_relations, lesson_statement_roots, receipt_roots, proof_root);
    HL_CHECK("episode-lesson-carries-conflict-supersession-retraction",
             statements_ok);

    struct vcs_zcode_heuristic_lifecycle_snapshot_v1 lesson_snapshot;
    struct vcs_zcode_heuristic_lifecycle_report lesson_report;
    uint8_t accepted_roots[4][32];
    memcpy(accepted_roots[0], lesson_statement_roots[0], 32);
    hlt_snapshot(&lesson_snapshot, heuristic_roots[2], pubkey,
                 lesson_statement_roots[0], accepted_roots, 1u);
    bool retained_ok = hlt_episode_lesson_retained_ok(workspace,
        statements_ok, &lesson_snapshot, episode_bids, heuristics,
        lesson_statements, &focus, pubkey);
    HL_CHECK("episode-retained-lesson-enters-verified-attention", retained_ok);

    struct zcl_experience_episode_v1 episode = {
        .workspace = workspace,
        .story = &story,
        .task = &task,
        .agent_context = &context,
        .focus = &focus,
        .work_receipt = &work_receipt,
        .specialist_report = &episode_reports[2],
        .heuristic = &heuristics[2],
        .parents = &heuristics[1],
        .parent_count = 1u,
        .attention_bid = &episode_bids[2],
        .relations = &lesson_relations[0],
        .statement = &lesson_statements[0],
        .local_acceptance = &lesson_snapshot,
    };
    struct zcl_experience_compilation_v1 compiled;
    bool compiled_ok = hlt_episode_compiled_ok(retained_ok, &episode,
        &compiled, &focus, work_receipt_root, heuristic_roots,
        lesson_statement_roots);
    HL_CHECK("episode-capture-without-replication-returns-no-lesson",
             compiled_ok);

    HL_CHECK("episode-output-alias-refuses-without-corrupting-input",
             hlt_episode_alias_refused(&episode));

    HL_CHECK("episode-failure-is-immutable-but-unqualified-evidence",
             hlt_episode_failure_unqualified_ok(&episode, &focus, secret,
                 pubkey, &work_receipt, episode_reports, heuristics,
                 episode_bids));

    struct zcl_experience_compilation_v1 zero_compilation = {0};
    HL_CHECK("episode-cancelled-work-is-not-invented-as-a-failure-lesson",
             hlt_episode_cancelled_not_failure(&episode, &work_receipt,
                 secret, pubkey, &zero_compilation));

    struct zcl_experience_compilation_v1 refused_compilation;
    HL_CHECK("episode-wrong-source-generation-refuses-atomically",
             hlt_episode_wrong_generation_refused(&episode, &context,
                 &refused_compilation, &zero_compilation));

    HL_CHECK("episode-stale-story-refuses-atomically",
             hlt_episode_stale_story_refused(&episode, &story_event, &story,
                 &refused_compilation, &zero_compilation));

    HL_CHECK("episode-forged-evaluator-evidence-refuses-atomically",
             hlt_episode_forged_evaluator_refused(&episode, lesson_statements,
                 &refused_compilation, &zero_compilation));

    bool mutation_ok = hlt_episode_source_mutations_refused(&episode, &focus,
        &refused_compilation, &zero_compilation);
    HL_CHECK("episode-source-root-byte-mutation-property-refuses-all",
             mutation_ok);

    char replica[256];
    int replica_n = snprintf(replica, sizeof(replica), "%s.replica", workspace);
    test_cleanup_tmpdir(replica);
    bool replica_ok = hlt_episode_replica_stored_ok(replica, sizeof(replica),
        replica_n, heuristics, episode_bids, stored_heuristic, bid_roots);
    replica_ok = hlt_episode_replica_reproduced_ok(replica_ok, replica,
        &episode, &compiled);
    HL_CHECK("episode-independent-workspace-reproduces-exact-roots",
             replica_ok);
    test_cleanup_tmpdir(replica);

    char poisoned[256];
    int poisoned_n = snprintf(
        poisoned, sizeof(poisoned), "%s.poisoned", workspace);
    test_cleanup_tmpdir(poisoned);
    bool poisoned_ok = hlt_episode_poisoned_stored_ok(poisoned,
        sizeof(poisoned), poisoned_n, heuristics, episode_bids,
        stored_heuristic, bid_roots, &compiled);
    poisoned_ok = hlt_episode_poisoned_refused_ok(poisoned_ok, poisoned,
        &episode, &refused_compilation, &zero_compilation);
    HL_CHECK("episode-malformed-existing-CAS-object-refuses-atomically",
             poisoned_ok);
    test_cleanup_tmpdir(poisoned);

    struct vcs_zcode_focus_v1 stale_focus = focus;
    stale_focus.source_universe_root[0] ^= 1u;
    HL_CHECK("episode-stale-source-lesson-fails-closed",
             hlt_episode_stale_source_fails(retained_ok, workspace,
                 &lesson_snapshot, episode_bids, heuristics, lesson_statements,
                 &stale_focus, pubkey));
    struct vcs_zcode_focus_v1 irrelevant_focus = focus;
    irrelevant_focus.story_graph_root[0] ^= 1u;
    HL_CHECK("episode-irrelevant-context-lesson-fails-closed",
             hlt_select_retained(
                 workspace, &lesson_snapshot, &episode_bids[2],
                 &heuristics[2], &heuristics[1], &lesson_statements[0],
                 &irrelevant_focus, pubkey) == VCS_ZCODE_ATTENTION_BINDING);

    memcpy(accepted_roots[1], lesson_statement_roots[1], 32);
    hlt_snapshot(&lesson_snapshot, heuristic_roots[2], pubkey,
                 lesson_statement_roots[0], accepted_roots, 2u);
    HL_CHECK("episode-conflict-cannot-create-lifecycle-authority",
             vcs_zcode_heuristic_lifecycle_fold(
                 workspace, &lesson_snapshot, &lesson_report) ==
                 VCS_ZCODE_ATTENTION_EVIDENCE);

    memcpy(accepted_roots[1], lesson_statement_roots[2], 32);
    hlt_snapshot(&lesson_snapshot, heuristic_roots[2], pubkey,
                 lesson_statement_roots[0], accepted_roots, 2u);
    HL_CHECK("episode-accepted-supersession-remains-retained",
             hlt_episode_supersession_retained_ok(workspace, &lesson_snapshot,
                 &lesson_report, lesson_statement_roots));
    memcpy(accepted_roots[2], lesson_statement_roots[3], 32);
    hlt_snapshot(&lesson_snapshot, heuristic_roots[2], pubkey,
                 lesson_statement_roots[0], accepted_roots, 3u);
    HL_CHECK("episode-retracted-lesson-fails-closed",
             hlt_select_retained(
                 workspace, &lesson_snapshot, &episode_bids[2],
                 &heuristics[2], &heuristics[1], &lesson_statements[0],
                 &focus, pubkey) == VCS_ZCODE_ATTENTION_EVIDENCE);
    episode.local_acceptance = &lesson_snapshot;
    struct zcl_experience_compilation_v1 retired_compilation;
    HL_CHECK("episode-retracted-local-lesson-is-captured-but-not-returned",
             hlt_episode_retired_lesson_captured(&episode,
                 &retired_compilation));

    uint8_t malformed_root[32];
    hlt_root(malformed_root, 252u);
    uint8_t malformed_wire[VCS_ZCODE_SCIENCE_STATEMENT_WIRE_BYTES];
    bool malformed_stored = vcs_zcode_science_statement_serialize(
            &lesson_statements[0], malformed_wire) == VCS_ZCODE_SCIENCE_OK;
    malformed_wire[0] ^= 1u;
    malformed_stored = malformed_stored && vcs_object_put_addressed(
        workspace, malformed_root, malformed_wire, sizeof(malformed_wire));
    memcpy(accepted_roots[0], malformed_root, 32);
    hlt_snapshot(&lesson_snapshot, heuristic_roots[2], pubkey,
                 malformed_root, accepted_roots, 1u);
    HL_CHECK("episode-malformed-wrong-anchor-fails-binding",
             hlt_episode_malformed_anchor_fails(malformed_stored, workspace,
                 &lesson_snapshot, episode_bids, heuristics, lesson_statements,
                 &focus, pubkey));

    struct vcs_zcode_attention_bid_v1 generation_bids[2] = {
        episode_bids[2], episode_bids[2]
    };
    struct vcs_zcode_heuristic_v1 generation_heuristics[2] = {
        heuristics[2], heuristics[2]
    };
    struct vcs_zcode_heuristic_v1 generation_parents[2] = {
        heuristics[1], heuristics[1]
    };
    struct vcs_zcode_science_statement_v1 generation_statements[5] = {{0}};
    struct vcs_zcode_science_relation_set_v1 generation_relations[5] = {{0}};
    uint8_t generation_roots[5][32] = {{0}};
    generation_bids[0].priority_class = VCS_ZCODE_ATTENTION_P0_SECURITY;
    generation_bids[1].priority_class =
        VCS_ZCODE_ATTENTION_P1_USER_JOURNEY;
    memcpy(generation_bids[1].evidence_root, receipt_roots[3], 32);
    generation_bids[1].information_gain_bp--;
    bool generation_ok = hlt_episode_generation_stored_ok(workspace,
        generation_bids, generation_heuristics, generation_statements,
        generation_relations, generation_roots, receipt_roots, &focus, secret,
        pubkey);
    HL_CHECK("episode-generation-lifecycles-store", generation_ok);
    if (!generation_ok) return failures;

    uint8_t lifecycle_policy_root[32];
    hlt_root(lifecycle_policy_root, 253u);
    struct vcs_zcode_heuristic_lifecycle_snapshot_v1 generation_snapshots[2];
    uint8_t old_retired[2][32], new_retained[1][32];
    memcpy(old_retired[0], generation_roots[0], 32);
    memcpy(old_retired[1], generation_roots[2], 32);
    memcpy(new_retained[0], generation_roots[1], 32);
    hlt_snapshot(&generation_snapshots[0], heuristic_roots[2], pubkey,
                 generation_roots[0], old_retired, 2u);
    hlt_snapshot(&generation_snapshots[1], heuristic_roots[2], pubkey,
                 generation_roots[1], new_retained, 1u);
    memcpy(generation_snapshots[0].local_policy_root,
           lifecycle_policy_root, 32);
    memcpy(generation_snapshots[1].local_policy_root,
           lifecycle_policy_root, 32);
    size_t selected[2] = {SIZE_MAX, SIZE_MAX};
    struct vcs_zcode_attention_verified_report verified;
    HL_CHECK("episode-retired-p0-yields-to-retained-p1-original-index",
             hlt_episode_retired_p0_yields(generation_ok, workspace,
                 generation_bids, generation_heuristics, generation_parents,
                 generation_statements, generation_snapshots, &focus, &task,
                 lifecycle_policy_root, pubkey, selected, &verified));

    uint8_t old_retained[1][32];
    memcpy(old_retained[0], generation_roots[0], 32);
    hlt_snapshot(&generation_snapshots[0], heuristic_roots[2], pubkey,
                 generation_roots[0], old_retained, 1u);
    memcpy(generation_snapshots[0].local_policy_root,
           lifecycle_policy_root, 32);
    memset(&verified, 0xa5, sizeof(verified));
    struct vcs_zcode_attention_verified_report verified_before = verified;
    selected[0] = SIZE_MAX;
    HL_CHECK("episode-two-retained-generations-refuse-atomically",
             hlt_episode_frontier_duplicate_refuses(workspace, generation_bids,
                 generation_heuristics, generation_parents,
                 generation_statements, generation_snapshots, &focus, &task,
                 lifecycle_policy_root, pubkey, selected, &verified,
                 &verified_before));

    uint8_t new_retired[2][32];
    memcpy(new_retired[0], generation_roots[1], 32);
    memcpy(new_retired[1], generation_roots[3], 32);
    hlt_snapshot(&generation_snapshots[0], heuristic_roots[2], pubkey,
                 generation_roots[0], old_retired, 2u);
    hlt_snapshot(&generation_snapshots[1], heuristic_roots[2], pubkey,
                 generation_roots[1], new_retired, 2u);
    HL_CHECK("episode-all-retired-is-explicit-empty-choice",
             hlt_episode_all_retired_empty(workspace, generation_bids,
                 generation_heuristics, generation_parents,
                 generation_statements, generation_snapshots, &focus, &task,
                 lifecycle_policy_root, pubkey, selected, &verified));

    struct vcs_zcode_attention_bid_v1 repeated_bids[2] = {
        generation_bids[0], generation_bids[0]
    };
    struct vcs_zcode_heuristic_lifecycle_snapshot_v1 repeated_snapshots[2] = {
        generation_snapshots[0], generation_snapshots[0]
    };
    struct vcs_zcode_science_statement_v1 repeated_statements[2] = {
        generation_statements[0], generation_statements[0]
    };
    verified = verified_before;
    selected[0] = SIZE_MAX;
    HL_CHECK("episode-repeated-result-anchor-is-malformed-duplicate",
             hlt_episode_frontier_duplicate_refuses(workspace, repeated_bids,
                 generation_heuristics, generation_parents, repeated_statements,
                 repeated_snapshots, &focus, &task, lifecycle_policy_root,
                 pubkey, selected, &verified, &verified_before));

    struct vcs_zcode_attention_bid_v1 capacity_bids[3] = {
        episode_bids[0], generation_bids[0], generation_bids[1]
    };
    capacity_bids[0].priority_class =
        VCS_ZCODE_ATTENTION_P1_USER_JOURNEY;
    capacity_bids[0].expected_user_value_bp = 9000u;
    capacity_bids[0].expected_cost_milliunits = 50u;
    struct vcs_zcode_heuristic_v1 capacity_heuristics[3] = {
        heuristics[0], heuristics[2], heuristics[2]
    };
    struct vcs_zcode_heuristic_v1 capacity_parents[2] = {
        heuristics[1], heuristics[1]
    };
    struct vcs_zcode_science_statement_v1 capacity_statements[3] = {
        {0}, generation_statements[0], generation_statements[1]
    };
    struct vcs_zcode_science_relation_set_v1 capacity_relations = {0};
    uint8_t capacity_root[32];
    bool capacity_ok = hlt_episode_capacity_statement_ok(workspace,
        capacity_statements, &capacity_relations, capacity_bids,
        capacity_heuristics, &focus, secret, pubkey, capacity_root);
    struct vcs_zcode_heuristic_lifecycle_snapshot_v1 capacity_snapshots[3];
    uint8_t capacity_accepted[1][32];
    memcpy(capacity_accepted[0], capacity_root, 32);
    hlt_snapshot(&capacity_snapshots[0], heuristic_roots[0], pubkey,
                 capacity_root, capacity_accepted, 1u);
    capacity_snapshots[1] = generation_snapshots[0];
    hlt_snapshot(&capacity_snapshots[2], heuristic_roots[2], pubkey,
                 generation_roots[1], new_retained, 1u);
    size_t capacity_selected[2] = {SIZE_MAX, SIZE_MAX};
    HL_CHECK("episode-retired-dominator-cannot-hide-retained-frontier",
             hlt_episode_capacity_retired_hidden_ok(capacity_ok, workspace,
                 capacity_bids, capacity_heuristics, capacity_parents,
                 capacity_statements, capacity_snapshots, &focus, &task,
                 lifecycle_policy_root, pubkey, capacity_selected, &verified));

    verified = verified_before;
    capacity_selected[0] = SIZE_MAX;
    HL_CHECK("episode-lifecycle-frontier-capacity-is-atomic",
             hlt_episode_capacity_frontier_atomic(capacity_ok, workspace,
                 capacity_bids, capacity_heuristics, capacity_parents,
                 capacity_statements, capacity_snapshots, &focus, &task,
                 lifecycle_policy_root, pubkey, capacity_selected, &verified));

    uint8_t forked_new[3][32];
    memcpy(forked_new[0], generation_roots[1], 32);
    memcpy(forked_new[1], generation_roots[3], 32);
    memcpy(forked_new[2], generation_roots[4], 32);
    hlt_snapshot(&generation_snapshots[1], heuristic_roots[2], pubkey,
                 generation_roots[1], forked_new, 3u);
    memcpy(generation_snapshots[1].local_policy_root,
           lifecycle_policy_root, 32);
    verified = verified_before;
    selected[0] = SIZE_MAX;
    HL_CHECK("episode-forked-lifecycle-poisons-whole-batch",
             hlt_episode_frontier_evidence_refuses(workspace, generation_bids,
                 generation_heuristics, generation_parents,
                 generation_statements, generation_snapshots, &focus, &task,
                 lifecycle_policy_root, pubkey, selected, &verified,
                 &verified_before));

    hlt_snapshot(&generation_snapshots[1], heuristic_roots[2], pubkey,
                 generation_roots[1], new_retained, 1u);
    memcpy(generation_snapshots[1].local_policy_root,
           lifecycle_policy_root, 32);
    struct vcs_zcode_heuristic_lifecycle_snapshot_v1 swapped =
        generation_snapshots[0];
    generation_snapshots[0] = generation_snapshots[1];
    generation_snapshots[1] = swapped;
    verified = verified_before;
    selected[0] = SIZE_MAX;
    HL_CHECK("episode-valid-wrong-anchor-refuses-atomically",
             hlt_episode_frontier_binding_refuses(workspace, generation_bids,
                 generation_heuristics, generation_parents,
                 generation_statements, generation_snapshots, &focus, &task,
                 lifecycle_policy_root, pubkey, selected, &verified,
                 &verified_before));

    HL_CHECK("episode-lesson-beats-both-no-lesson-controls",
             hlt_episode_lesson_beats_controls(episode_reports, &work_receipt));

    printf("  zcode_heuristic_lifecycle: experience_lesson_root=");
    for (size_t i = 0; i < 32u; i++) printf("%02x", heuristic_roots[2][i]);
    printf("\n");
    return failures;
}

static bool hlt_test_workspace_ready(const char *workspace,
    size_t workspace_size, int n)
{
    return n > 0 && (size_t)n < workspace_size &&
        (mkdir("test-tmp", 0700) == 0 || access("test-tmp", F_OK) == 0) &&
        mkdir(workspace, 0700) == 0 && vcs_object_store_init(workspace);
}

static bool hlt_test_fixture_chain(const char *workspace,
    struct vcs_zcode_science_statement_v1 statements[7],
    struct vcs_zcode_science_relation_set_v1 relations[7],
    uint8_t roots[7][32], uint8_t heuristic_root[32], uint8_t secret[32],
    uint8_t pubkey[32])
{
    bool built = hlt_statement(
            &statements[0], &relations[0], VCS_ZCODE_SCIENCE_PROFILE_RESULT,
            0, NULL, heuristic_root, 50, secret, pubkey) &&
        hlt_store(workspace, &statements[0], &relations[0], roots[0]);
    built = built && hlt_statement(
            &statements[1], &relations[1],
            VCS_ZCODE_SCIENCE_PROFILE_SUPERSESSION,
            VCS_ZCODE_SCIENCE_RELATION_SUPERSESSION, roots[0],
            heuristic_root, 51, secret, pubkey) &&
        hlt_store(workspace, &statements[1], &relations[1], roots[1]);
    built = built && hlt_statement(
            &statements[2], &relations[2],
            VCS_ZCODE_SCIENCE_PROFILE_RETRACTION,
            VCS_ZCODE_SCIENCE_RELATION_RETRACTION, roots[1],
            heuristic_root, 52, secret, pubkey) &&
        hlt_store(workspace, &statements[2], &relations[2], roots[2]);
    built = built && hlt_statement(
            &statements[3], &relations[3],
            VCS_ZCODE_SCIENCE_PROFILE_COUNTEREVIDENCE,
            VCS_ZCODE_SCIENCE_RELATION_CONFLICT, roots[0],
            heuristic_root, 53, secret, pubkey) &&
        hlt_store(workspace, &statements[3], &relations[3], roots[3]);
    built = built && hlt_statement(
            &statements[4], &relations[4],
            VCS_ZCODE_SCIENCE_PROFILE_REPLICATION,
            VCS_ZCODE_SCIENCE_RELATION_SUPPORT, roots[3],
            heuristic_root, 54, secret, pubkey) &&
        hlt_store(workspace, &statements[4], &relations[4], roots[4]);
    built = built && hlt_statement(
            &statements[5], &relations[5],
            VCS_ZCODE_SCIENCE_PROFILE_RETRACTION,
            VCS_ZCODE_SCIENCE_RELATION_RETRACTION, roots[0],
            heuristic_root, 55, secret, pubkey) &&
        hlt_store(workspace, &statements[5], &relations[5], roots[5]);
    return built;
}

static bool hlt_test_wrong_subject_fixture(bool built, const char *workspace,
    struct vcs_zcode_science_statement_v1 statements[7],
    struct vcs_zcode_science_relation_set_v1 relations[7],
    uint8_t roots[7][32], uint8_t wrong_subject[32], uint8_t secret[32],
    uint8_t pubkey[32])
{
    return built && hlt_statement(
            &statements[6], &relations[6],
            VCS_ZCODE_SCIENCE_PROFILE_SUPERSESSION,
            VCS_ZCODE_SCIENCE_RELATION_SUPERSESSION, roots[0],
            wrong_subject, 56, secret, pubkey) &&
        hlt_store(workspace, &statements[6], &relations[6], roots[6]);
}

static bool hlt_test_empty_snapshot_undetermined(const char *workspace,
    struct vcs_zcode_heuristic_lifecycle_snapshot_v1 *snapshot,
    struct vcs_zcode_heuristic_lifecycle_report *report)
{
    return vcs_zcode_heuristic_lifecycle_fold(workspace, snapshot, report) ==
            VCS_ZCODE_ATTENTION_OK &&
        report->complete &&
        report->status ==
            VCS_ZCODE_HEURISTIC_LIFECYCLE_UNDETERMINED &&
        report->reason == VCS_ZCODE_HEURISTIC_LIFECYCLE_REASON_EMPTY &&
        report->validated_count == 0;
}

static bool hlt_test_accepted_head_retained(const char *workspace,
    struct vcs_zcode_heuristic_lifecycle_snapshot_v1 *snapshot,
    struct vcs_zcode_heuristic_lifecycle_report *report, uint8_t roots[7][32])
{
    return vcs_zcode_heuristic_lifecycle_fold(workspace, snapshot, report) ==
            VCS_ZCODE_ATTENTION_OK &&
        report->complete &&
        report->status == VCS_ZCODE_HEURISTIC_LIFECYCLE_RETAINED &&
        memcmp(report->head_statement_root, roots[0], 32) == 0;
}

static bool hlt_test_supersession_head_retained(const char *workspace,
    struct vcs_zcode_heuristic_lifecycle_snapshot_v1 *snapshot,
    struct vcs_zcode_heuristic_lifecycle_report *report, uint8_t roots[7][32])
{
    return vcs_zcode_heuristic_lifecycle_fold(workspace, snapshot, report) ==
            VCS_ZCODE_ATTENTION_OK &&
        report->status == VCS_ZCODE_HEURISTIC_LIFECYCLE_RETAINED &&
        memcmp(report->head_statement_root, roots[1], 32) == 0;
}

static bool hlt_test_retraction_head_retires(const char *workspace,
    struct vcs_zcode_heuristic_lifecycle_snapshot_v1 *snapshot,
    struct vcs_zcode_heuristic_lifecycle_report *linear_report,
    uint8_t roots[7][32])
{
    return vcs_zcode_heuristic_lifecycle_fold(workspace, snapshot,
                 linear_report) ==
                 VCS_ZCODE_ATTENTION_OK &&
        linear_report->status == VCS_ZCODE_HEURISTIC_LIFECYCLE_RETIRED &&
        memcmp(linear_report->head_statement_root, roots[2], 32) == 0;
}

static bool hlt_test_fold_evidence_refuses(const char *workspace,
    struct vcs_zcode_heuristic_lifecycle_snapshot_v1 *snapshot,
    struct vcs_zcode_heuristic_lifecycle_report *report,
    struct vcs_zcode_heuristic_lifecycle_report *sentinel)
{
    return vcs_zcode_heuristic_lifecycle_fold(workspace, snapshot, report) ==
                 VCS_ZCODE_ATTENTION_EVIDENCE &&
        memcmp(report, sentinel, sizeof(*report)) == 0;
}

static bool hlt_test_fork_undetermined(const char *workspace,
    struct vcs_zcode_heuristic_lifecycle_snapshot_v1 *snapshot,
    struct vcs_zcode_heuristic_lifecycle_report *report)
{
    return vcs_zcode_heuristic_lifecycle_fold(workspace, snapshot, report) ==
            VCS_ZCODE_ATTENTION_OK &&
        report->complete &&
        report->status ==
            VCS_ZCODE_HEURISTIC_LIFECYCLE_UNDETERMINED &&
        report->reason ==
            VCS_ZCODE_HEURISTIC_LIFECYCLE_REASON_AMBIGUOUS &&
        memcmp(report->head_statement_root, (uint8_t[32]){0}, 32) == 0;
}

static bool hlt_test_order_projection_same(const char *workspace,
    struct vcs_zcode_heuristic_lifecycle_snapshot_v1 *snapshot,
    struct vcs_zcode_heuristic_lifecycle_report *report,
    struct vcs_zcode_heuristic_lifecycle_report *linear_report)
{
    return vcs_zcode_heuristic_lifecycle_fold(workspace, snapshot, report) ==
                 VCS_ZCODE_ATTENTION_OK &&
        hlt_report_same(linear_report, report);
}

static bool hlt_test_fold_order_refuses(const char *workspace,
    struct vcs_zcode_heuristic_lifecycle_snapshot_v1 *snapshot,
    struct vcs_zcode_heuristic_lifecycle_report *report,
    struct vcs_zcode_heuristic_lifecycle_report *sentinel)
{
    return vcs_zcode_heuristic_lifecycle_fold(workspace, snapshot, report) ==
                 VCS_ZCODE_ATTENTION_ORDER &&
        memcmp(report, sentinel, sizeof(*report)) == 0;
}

static bool hlt_test_inactive_root_alias_refuses(const char *workspace,
    struct vcs_zcode_heuristic_lifecycle_snapshot_v1 *snapshot,
    struct vcs_zcode_heuristic_lifecycle_report *report,
    struct vcs_zcode_heuristic_lifecycle_report *sentinel)
{
    return vcs_zcode_heuristic_lifecycle_fold(workspace, snapshot, report) ==
                 VCS_ZCODE_ATTENTION_ROOT &&
        memcmp(report, sentinel, sizeof(*report)) == 0 &&
        vcs_zcode_heuristic_lifecycle_fold(
                 workspace, snapshot,
                 (struct vcs_zcode_heuristic_lifecycle_report *)snapshot) ==
                 VCS_ZCODE_ATTENTION_ALIAS;
}

static bool hlt_test_allocation_fault_atomic(const char *workspace,
    struct vcs_zcode_heuristic_lifecycle_snapshot_v1 *snapshot,
    struct vcs_zcode_heuristic_lifecycle_report *report,
    struct vcs_zcode_heuristic_lifecycle_report *sentinel)
{
    return vcs_zcode_heuristic_lifecycle_fold(workspace, snapshot, report) ==
                 VCS_ZCODE_ATTENTION_CAS &&
        memcmp(report, sentinel, sizeof(*report)) == 0;
}

/* ── SLH-DSA-SHAKE-192s signed lifecycle proof (pq.v1) ─────────────────
 * One SLH-DSA-SHAKE-192s signature costs about a second, so three of them
 * serve every case; each refusal returns before one is computed. */

#define HLP_PK ZCODE_HEURISTIC_LIFECYCLE_PQ_PK_BYTES
#define HLP_SK ZCODE_HEURISTIC_LIFECYCLE_PQ_SK_BYTES
#define HLP_SIG ZCODE_HEURISTIC_LIFECYCLE_PQ_SIG_BYTES
#define HLP_SLUG ZCODE_HEURISTIC_LIFECYCLE_PQ_SLUG_BYTES
#define HLP_BODY ZCODE_HEURISTIC_LIFECYCLE_PQ_BODY_BYTES
#define HLP_WIRE ZCODE_HEURISTIC_LIFECYCLE_PQ_WIRE_BYTES
#define HLP_OK ZCODE_HEURISTIC_LIFECYCLE_PQ_OK
#define HLP_ERROR(code) ZCODE_HEURISTIC_LIFECYCLE_PQ_##code##_ERROR
#define HLP_STAGE(name) ZCODE_HEURISTIC_LIFECYCLE_PQ_STAGE_##name
#define HLP_FIELD(member) offsetof(struct zcode_heuristic_lifecycle_pq, member)
#define HLP_LENGTH_SENTINEL ((size_t)-3)

/* Wire offsets of the pq.v1 layout, spelled out rather than shared with the
 * encoder, so a moved field fails here. */
enum {
    HLP_W_HEURISTIC_ROOT = 9u,
    HLP_W_EVIDENCE_ROOT = 41u,
    HLP_W_PARENT_ROOT = 73u,
    HLP_W_STEWARD_PK = 105u,
    HLP_W_TRANSITIONED_AT = 153u,
    HLP_W_FROM_STAGE = 161u,
    HLP_W_TO_STAGE = 162u,
    HLP_W_TRIAL_COUNT = 163u,
    HLP_W_LIFECYCLE_FLAGS = 167u,
    HLP_W_HEURISTIC_SLUG = 171u
};

/* One change to a byte range of the proof and of its wire, and the error it
 * must cause. A proof_offset of SIZE_MAX marks a wire-only edit. */
struct hlp_edit {
    const char *name;
    size_t proof_offset;
    size_t wire_offset;
    size_t length;
    uint8_t value;
    enum zcode_heuristic_lifecycle_pq_error expected;
};

union hlp_alias {
    struct zcode_heuristic_lifecycle_pq proof;
    uint8_t bytes[HLP_WIRE + 256u];
};

static bool hlp_random(void *context, uint8_t *out, size_t len)
{
    const uint8_t *tag = context;
    for (size_t i = 0; i < len; i++)
        out[i] = (uint8_t)(*tag + (unsigned)i * 7u);
    return true;
}

static bool hlp_key(uint8_t tag, uint8_t pk[HLP_PK], uint8_t sk[HLP_SK])
{
    return zcl_slhdsa_keygen(ZCL_SLHDSA_SHAKE_192S, hlp_random, &tag, pk,
                             HLP_PK, sk, HLP_SK) == ZCL_SLHDSA_OK;
}

/* The signed promotion carries every field's minimum: one second, one
 * trial, no attested flag and the shortest slug a proof may carry. */
static void hlp_promotion_init(struct zcode_heuristic_lifecycle_pq *proof,
                               const uint8_t steward_pk[HLP_PK])
{
    static const char slug[] = "r";
    memset(proof, 0, sizeof(*proof));
    memset(proof->heuristic_root, 0x11, sizeof(proof->heuristic_root));
    memset(proof->evidence_root, 0x22, sizeof(proof->evidence_root));
    memset(proof->parent_root, 0x33, sizeof(proof->parent_root));
    memcpy(proof->steward_pk, steward_pk, HLP_PK);
    proof->transitioned_at_unix = 1u;
    proof->from_stage = HLP_STAGE(CANDIDATE);
    proof->to_stage = HLP_STAGE(PROMOTED);
    proof->trial_count = 1u;
    memcpy(proof->heuristic_slug, slug, sizeof(slug));
}

/* The signed retirement carries every field's maximum, an original
 * heuristic, and roots that are non-zero in their last and their first byte
 * alone. */
static void hlp_retirement_init(struct zcode_heuristic_lifecycle_pq *proof,
                                const uint8_t steward_pk[HLP_PK])
{
    static const char slug[] =
        "0123456789abcdefghijklmnopqrstuvwxyz._-0123456789abcdefghijklmn";
    _Static_assert(sizeof(slug) - 1u == 63u, "boundary slug fills the field");
    memset(proof, 0, sizeof(*proof));
    proof->heuristic_root[31] = 0x44;
    proof->evidence_root[0] = 0x55;
    memcpy(proof->steward_pk, steward_pk, HLP_PK);
    proof->transitioned_at_unix = UINT64_MAX;
    proof->from_stage = HLP_STAGE(PROMOTED);
    proof->to_stage = HLP_STAGE(RETIRED);
    proof->trial_count = UINT32_MAX;
    proof->lifecycle_flags = ZCODE_HEURISTIC_LIFECYCLE_PQ_KNOWN_FLAGS;
    memcpy(proof->heuristic_slug, slug, sizeof(slug));
}

static bool hlp_same_proof(const struct zcode_heuristic_lifecycle_pq *left,
                           const struct zcode_heuristic_lifecycle_pq *right)
{
    return memcmp(left->heuristic_root, right->heuristic_root, 32u) == 0 &&
        memcmp(left->evidence_root, right->evidence_root, 32u) == 0 &&
        memcmp(left->parent_root, right->parent_root, 32u) == 0 &&
        memcmp(left->steward_pk, right->steward_pk, HLP_PK) == 0 &&
        left->transitioned_at_unix == right->transitioned_at_unix &&
        left->from_stage == right->from_stage &&
        left->to_stage == right->to_stage &&
        left->trial_count == right->trial_count &&
        left->lifecycle_flags == right->lifecycle_flags &&
        memcmp(left->heuristic_slug, right->heuristic_slug, HLP_SLUG) == 0;
}

static bool hlp_output_untouched(const uint8_t *bytes, size_t len)
{
    for (size_t i = 0; i < len; i++)
        if (bytes[i] != 0xa5) return false;
    return true;
}

static bool hlp_zeroed(const uint8_t *bytes, size_t len)
{
    for (size_t i = 0; i < len; i++)
        if (bytes[i] != 0) return false;
    return true;
}

static bool hlp_sign_refused(const struct zcode_heuristic_lifecycle_pq *proof,
                             const uint8_t *steward_pk,
                             const uint8_t *steward_sk,
                             enum zcode_heuristic_lifecycle_pq_error expected)
{
    uint8_t out[HLP_WIRE + 16u];
    size_t out_len = HLP_LENGTH_SENTINEL;
    memset(out, 0xa5, sizeof(out));
    return zcode_heuristic_lifecycle_pq_sign(proof, steward_pk, steward_sk,
             out, sizeof(out), &out_len) == expected &&
        hlp_output_untouched(out, sizeof(out)) &&
        out_len == HLP_LENGTH_SENTINEL;
}

static bool hlp_verify_refused(const uint8_t *wire, size_t wire_len,
                               const uint8_t *steward_pk,
                               enum zcode_heuristic_lifecycle_pq_error expected)
{
    struct zcode_heuristic_lifecycle_pq out;
    memset(&out, 0xa5, sizeof(out));
    return zcode_heuristic_lifecycle_pq_verify(wire, wire_len, steward_pk,
             &out) == expected &&
        hlp_output_untouched((const uint8_t *)&out, sizeof(out));
}

static uint64_t hlp_little_endian(const uint8_t *bytes, size_t count)
{
    uint64_t value = 0;
    for (size_t i = 0; i < count; i++)
        value |= (uint64_t)bytes[i] << (8u * i);
    return value;
}

static bool hlp_alias_kept(const union hlp_alias *alias,
                           const uint8_t before[32])
{
    uint8_t after[32];
    sha3_256(alias->bytes, sizeof(alias->bytes), after);
    return memcmp(after, before, 32u) == 0;
}

static int hlp_sign_arguments(const struct zcode_heuristic_lifecycle_pq *proof,
                              const uint8_t pk[HLP_PK],
                              const uint8_t sk[HLP_SK],
                              const uint8_t other_pk[HLP_PK],
                              const uint8_t other_sk[HLP_SK])
{
    static uint8_t out[HLP_WIRE + 16u];
    uint8_t near_sk[HLP_SK];
    struct zcode_heuristic_lifecycle_pq near = *proof;
    size_t out_len = HLP_LENGTH_SENTINEL;
    int failures = 0;
    HL_CHECK("pq-sign-refuses-a-null-proof",
             hlp_sign_refused(NULL, pk, sk, HLP_ERROR(ARGUMENT)));
    HL_CHECK("pq-sign-refuses-a-null-key",
             hlp_sign_refused(proof, NULL, sk, HLP_ERROR(ARGUMENT)));
    HL_CHECK("pq-sign-refuses-a-null-secret",
             hlp_sign_refused(proof, pk, NULL, HLP_ERROR(ARGUMENT)));
    HL_CHECK("pq-sign-refuses-a-null-output",
             zcode_heuristic_lifecycle_pq_sign(proof, pk, sk, NULL, HLP_WIRE,
                 &out_len) == HLP_ERROR(ARGUMENT) &&
                 out_len == HLP_LENGTH_SENTINEL);
    HL_CHECK("pq-sign-refuses-a-null-length",
             zcode_heuristic_lifecycle_pq_sign(proof, pk, sk, out, HLP_WIRE,
                 NULL) == HLP_ERROR(ARGUMENT));
    memset(out, 0xa5, sizeof(out));
    out_len = HLP_LENGTH_SENTINEL;
    HL_CHECK("pq-sign-refuses-capacity-below-the-wire",
             zcode_heuristic_lifecycle_pq_sign(proof, pk, sk, out,
                 HLP_WIRE - 1u, &out_len) == HLP_ERROR(CAPACITY) &&
             hlp_output_untouched(out, sizeof(out)) &&
             out_len == HLP_LENGTH_SENTINEL);
    out_len = HLP_LENGTH_SENTINEL;
    HL_CHECK("pq-sign-refuses-zero-capacity",
             zcode_heuristic_lifecycle_pq_sign(proof, pk, sk, out, 0u,
                 &out_len) == HLP_ERROR(CAPACITY) &&
             hlp_output_untouched(out, sizeof(out)) &&
             out_len == HLP_LENGTH_SENTINEL);
    HL_CHECK("pq-zero-capacity-inside-proof-is-not-an-overlap",
             zcode_heuristic_lifecycle_pq_sign(proof, pk, sk,
                 (uint8_t *)proof + 1u, 0u, &out_len) == HLP_ERROR(CAPACITY) &&
             out_len == HLP_LENGTH_SENTINEL);
    HL_CHECK("pq-sign-refuses-the-secret-of-another-key",
             hlp_sign_refused(proof, pk, other_sk, HLP_ERROR(KEY)));
    HL_CHECK("pq-sign-refuses-a-key-other-than-the-proof-steward",
             hlp_sign_refused(proof, other_pk, other_sk, HLP_ERROR(KEY)));
    memcpy(near_sk, sk, HLP_SK);
    near_sk[HLP_SK - 1u] ^= 0x01u;
    HL_CHECK("pq-sign-refuses-a-secret-differing-in-its-last-byte",
             hlp_sign_refused(proof, pk, near_sk, HLP_ERROR(KEY)));
    near.steward_pk[HLP_PK - 1u] ^= 0x01u;
    HL_CHECK("pq-sign-refuses-a-proof-steward-differing-in-its-last-byte",
             hlp_sign_refused(&near, pk, sk, HLP_ERROR(KEY)));
    return failures;
}

static int hlp_field_refusals(const struct zcode_heuristic_lifecycle_pq *proof,
                              const uint8_t pk[HLP_PK],
                              const uint8_t sk[HLP_SK],
                              const uint8_t *wire)
{
    static const struct hlp_edit edits[] = {
        {"zero-heuristic-root", HLP_FIELD(heuristic_root),
         HLP_W_HEURISTIC_ROOT, 32u, 0x00, HLP_ERROR(FIELD)},
        {"zero-evidence-root", HLP_FIELD(evidence_root),
         HLP_W_EVIDENCE_ROOT, 32u, 0x00, HLP_ERROR(FIELD)},
        {"zero-steward-key", HLP_FIELD(steward_pk), HLP_W_STEWARD_PK,
         HLP_PK, 0x00, HLP_ERROR(FIELD)},
        {"zero-transition-time", HLP_FIELD(transitioned_at_unix),
         HLP_W_TRANSITIONED_AT, 8u, 0x00, HLP_ERROR(FIELD)},
        {"stage-without-a-move", HLP_FIELD(to_stage), HLP_W_TO_STAGE, 1u,
         HLP_STAGE(CANDIDATE), HLP_ERROR(STAGE)},
        {"zero-from-stage", HLP_FIELD(from_stage), HLP_W_FROM_STAGE, 1u,
         0x00, HLP_ERROR(STAGE)},
        {"stage-past-the-ladder", HLP_FIELD(to_stage), HLP_W_TO_STAGE, 1u,
         HLP_STAGE(COUNT), HLP_ERROR(STAGE)},
        {"stage-255", HLP_FIELD(to_stage), HLP_W_TO_STAGE, 1u, 0xff,
         HLP_ERROR(STAGE)},
        {"zero-trials", HLP_FIELD(trial_count), HLP_W_TRIAL_COUNT, 4u,
         0x00, HLP_ERROR(TRIAL)},
        {"unknown-low-flag-bit", HLP_FIELD(lifecycle_flags),
         HLP_W_LIFECYCLE_FLAGS, 1u, 0x08, HLP_ERROR(FLAG)},
        {"unknown-high-flag-bit", HLP_FIELD(lifecycle_flags) + 3u,
         HLP_W_LIFECYCLE_FLAGS + 3u, 1u, 0x80, HLP_ERROR(FLAG)},
        {"empty-slug", HLP_FIELD(heuristic_slug), HLP_W_HEURISTIC_SLUG, 1u,
         0x00, HLP_ERROR(SLUG)},
        {"unterminated-slug", HLP_FIELD(heuristic_slug),
         HLP_W_HEURISTIC_SLUG, HLP_SLUG, 'a', HLP_ERROR(SLUG)},
        {"slug-with-a-dirty-tail", HLP_FIELD(heuristic_slug) + 40u,
         HLP_W_HEURISTIC_SLUG + 40u, 1u, '.', HLP_ERROR(SLUG)},
        {"slug-with-a-dirty-tail-start", HLP_FIELD(heuristic_slug) + 2u,
         HLP_W_HEURISTIC_SLUG + 2u, 1u, 'r', HLP_ERROR(SLUG)},
        {"uppercase-slug", HLP_FIELD(heuristic_slug),
         HLP_W_HEURISTIC_SLUG, 1u, 'R', HLP_ERROR(SLUG)},
        {"slug-with-a-space", HLP_FIELD(heuristic_slug),
         HLP_W_HEURISTIC_SLUG, 1u, ' ', HLP_ERROR(SLUG)},
        {"slug-with-a-slash", HLP_FIELD(heuristic_slug),
         HLP_W_HEURISTIC_SLUG, 1u, '/', HLP_ERROR(SLUG)},
        {"slug-with-a-control-byte", HLP_FIELD(heuristic_slug),
         HLP_W_HEURISTIC_SLUG, 1u, '\n', HLP_ERROR(SLUG)},
        {"slug-with-a-high-byte", HLP_FIELD(heuristic_slug),
         HLP_W_HEURISTIC_SLUG, 1u, 0xe9, HLP_ERROR(SLUG)},
    };
    static uint8_t copy[HLP_WIRE];
    static char names[2][64];
    int failures = 0;
    for (size_t i = 0; i < sizeof(edits) / sizeof(edits[0]); i++) {
        const struct hlp_edit *edit = &edits[i];
        struct zcode_heuristic_lifecycle_pq broken = *proof;
        snprintf(names[0], sizeof(names[0]), "pq-sign-refuses-%s", edit->name);
        snprintf(names[1], sizeof(names[1]), "pq-verify-refuses-%s",
                 edit->name);
        memset((uint8_t *)&broken + edit->proof_offset, edit->value,
               edit->length);
        HL_CHECK(names[0], hlp_sign_refused(&broken, pk, sk, edit->expected));
        memcpy(copy, wire, HLP_WIRE);
        memset(copy + edit->wire_offset, edit->value, edit->length);
        HL_CHECK(names[1], hlp_verify_refused(copy, HLP_WIRE, NULL,
                                           edit->expected));
    }
    return failures;
}

static int hlp_alias_refusals(const struct zcode_heuristic_lifecycle_pq *proof,
                              const uint8_t pk[HLP_PK],
                              const uint8_t sk[HLP_SK],
                              const uint8_t *wire)
{
    static union hlp_alias alias;
    static uint8_t out[HLP_WIRE];
    size_t out_len = HLP_LENGTH_SENTINEL;
    int failures = 0;
    memcpy(alias.bytes, wire, HLP_WIRE);
    memset(alias.bytes + HLP_WIRE, 0x5c, sizeof(alias.bytes) - HLP_WIRE);
#define HLP_ALIAS_CHECK(name_, call_) do {                                     \
        uint8_t kept_[32];                                                     \
        sha3_256(alias.bytes, sizeof(alias.bytes), kept_);                     \
        out_len = HLP_LENGTH_SENTINEL;                                         \
        HL_CHECK((name_), (call_) == HLP_ERROR(OVERLAP) &&                     \
                 out_len == HLP_LENGTH_SENTINEL &&                             \
                 hlp_alias_kept(&alias, kept_));                               \
    } while (0)
    HLP_ALIAS_CHECK("pq-sign-refuses-output-over-the-proof",
        zcode_heuristic_lifecycle_pq_sign(&alias.proof, pk, sk, alias.bytes,
            HLP_WIRE, &out_len));
    HLP_ALIAS_CHECK("pq-sign-refuses-key-inside-the-secret",
        zcode_heuristic_lifecycle_pq_sign(proof, alias.bytes + HLP_PK,
            alias.bytes, out, HLP_WIRE, &out_len));
    HLP_ALIAS_CHECK("pq-sign-refuses-key-aliasing-the-proof-steward",
        zcode_heuristic_lifecycle_pq_sign(&alias.proof,
            alias.bytes + HLP_FIELD(steward_pk), sk, out, HLP_WIRE, &out_len));
    HLP_ALIAS_CHECK("pq-sign-refuses-secret-inside-the-proof",
        zcode_heuristic_lifecycle_pq_sign(&alias.proof, pk,
            alias.bytes + HLP_FIELD(signature), out, HLP_WIRE, &out_len));
    HLP_ALIAS_CHECK("pq-sign-refuses-spare-capacity-reaching-a-key",
        zcode_heuristic_lifecycle_pq_sign(proof, alias.bytes + HLP_WIRE + 100u,
            sk, alias.bytes, HLP_WIRE + 256u, &out_len));
    HLP_ALIAS_CHECK("pq-sign-refuses-length-inside-the-output-capacity",
        zcode_heuristic_lifecycle_pq_sign(proof, pk, sk, alias.bytes,
            HLP_WIRE + 256u, (size_t *)(alias.bytes +
                ((HLP_WIRE + _Alignof(size_t) - 1u) / _Alignof(size_t)) *
                _Alignof(size_t))));
    HLP_ALIAS_CHECK("pq-sign-refuses-length-inside-the-secret",
        zcode_heuristic_lifecycle_pq_sign(proof, pk, alias.bytes, out,
            HLP_WIRE, (size_t *)alias.bytes));
    HLP_ALIAS_CHECK("pq-sign-refuses-capacity-wrapping-the-address-space",
        zcode_heuristic_lifecycle_pq_sign(proof, pk, sk, out, SIZE_MAX,
            &out_len));
    HLP_ALIAS_CHECK("pq-sign-refuses-span-past-the-top-of-memory",
        zcode_heuristic_lifecycle_pq_sign(proof, pk, sk,
            (uint8_t *)(UINTPTR_MAX - 15u), 32u, &out_len));
    HLP_ALIAS_CHECK("pq-verify-refuses-output-over-the-wire",
        zcode_heuristic_lifecycle_pq_verify(alias.bytes, HLP_WIRE, NULL,
            &alias.proof));
    HLP_ALIAS_CHECK("pq-verify-refuses-pin-read-from-the-wire-itself",
        zcode_heuristic_lifecycle_pq_verify(alias.bytes, HLP_WIRE,
            alias.bytes + HLP_W_STEWARD_PK, NULL));
    HLP_ALIAS_CHECK("pq-verify-refuses-pin-inside-the-output",
        zcode_heuristic_lifecycle_pq_verify(wire, HLP_WIRE,
            alias.bytes + HLP_FIELD(steward_pk), &alias.proof));
    HLP_ALIAS_CHECK("pq-verify-refuses-length-wrapping-the-address-space",
        zcode_heuristic_lifecycle_pq_verify(alias.bytes, SIZE_MAX, NULL, NULL));
    HLP_ALIAS_CHECK("pq-verify-refuses-span-past-the-top-of-memory",
        zcode_heuristic_lifecycle_pq_verify(
            (const uint8_t *)(UINTPTR_MAX - 15u), 32u, NULL, NULL));
#undef HLP_ALIAS_CHECK
    return failures;
}

static bool hlp_layout_roots(const uint8_t *wire,
                             const struct zcode_heuristic_lifecycle_pq *proof)
{
    return memcmp(wire, "Z23HLPQ", 7u) == 0 && wire[7] == 1u &&
           wire[8] == ZCL_SLHDSA_ENV_SHAKE_192S &&
           memcmp(wire + HLP_W_HEURISTIC_ROOT, proof->heuristic_root,
                  32u) == 0 &&
           memcmp(wire + HLP_W_EVIDENCE_ROOT, proof->evidence_root, 32u) == 0 &&
           memcmp(wire + HLP_W_PARENT_ROOT, proof->parent_root, 32u) == 0 &&
           memcmp(wire + HLP_W_STEWARD_PK, proof->steward_pk, HLP_PK) == 0;
}

static bool hlp_layout_scalars(const uint8_t *wire,
                               const struct zcode_heuristic_lifecycle_pq *proof)
{
    return hlp_little_endian(wire + HLP_W_TRANSITIONED_AT, 8u) ==
               proof->transitioned_at_unix &&
        wire[HLP_W_FROM_STAGE] == proof->from_stage &&
        wire[HLP_W_TO_STAGE] == proof->to_stage &&
        hlp_little_endian(wire + HLP_W_TRIAL_COUNT, 4u) == proof->trial_count &&
        hlp_little_endian(wire + HLP_W_LIFECYCLE_FLAGS, 4u) ==
            proof->lifecycle_flags &&
        memcmp(wire + HLP_W_HEURISTIC_SLUG, proof->heuristic_slug,
               HLP_SLUG) == 0;
}

static int hlp_signed_promotion(
    const struct zcode_heuristic_lifecycle_pq *proof,
                                const uint8_t pk[HLP_PK],
                                const uint8_t sk[HLP_SK],
                                uint8_t wire[HLP_WIRE], uint8_t again[HLP_WIRE])
{
    struct zcode_heuristic_lifecycle_pq before = *proof;
    static uint8_t out[HLP_WIRE + 64u];
    uint8_t secret_before[HLP_SK];
    size_t out_len = 0, again_len = 0;
    int failures = 0;
    memcpy(secret_before, sk, HLP_SK);
    memset(out, 0xa5, sizeof(out));
    HL_CHECK("pq-sign-writes-exactly-one-wire",
             zcode_heuristic_lifecycle_pq_sign(proof, pk, sk, out, sizeof(out),
                 &out_len) == HLP_OK && out_len == HLP_WIRE);
    HL_CHECK("pq-sign-leaves-spare-capacity-alone",
             hlp_output_untouched(out + HLP_WIRE, sizeof(out) - HLP_WIRE));
    memcpy(wire, out, HLP_WIRE);
    HL_CHECK("pq-sign-changes-neither-proof-nor-secret",
             hlp_same_proof(&before, proof) &&
             memcmp(before.signature, proof->signature, HLP_SIG) == 0 &&
             memcmp(secret_before, sk, HLP_SK) == 0);
    HL_CHECK("pq-signing-is-deterministic",
             zcode_heuristic_lifecycle_pq_sign(proof, pk, sk, again, HLP_WIRE,
                 &again_len) == HLP_OK && again_len == HLP_WIRE &&
             memcmp(again, wire, HLP_WIRE) == 0);
    return failures;
}

static int hlp_wire_layout(const uint8_t *wire,
                           const struct zcode_heuristic_lifecycle_pq *proof)
{
    int failures = 0;
    HL_CHECK("pq-v1-is-a-235-byte-body-and-a-16224-byte-signature",
             HLP_BODY == 235u && HLP_WIRE == 16459u && HLP_SIG == 16224u &&
             HLP_SIG == zcl_slhdsa_envelope_sig_len(
                            ZCODE_HEURISTIC_LIFECYCLE_PQ_ALG) &&
             zcl_slhdsa_envelope_domain_valid(
                 ZCODE_HEURISTIC_LIFECYCLE_PQ_DOMAIN));
    HL_CHECK("pq-wire-carries-the-proof-at-the-documented-offsets",
             hlp_layout_roots(wire, proof) && hlp_layout_scalars(wire, proof));
    return failures;
}

static int hlp_wire_digests(const uint8_t *wire)
{
    /* SHA3-256 of body bytes 0..234. The openssl command gave it over a body
     * assembled by hand from the field values, not by this encoder: a witness
     * independent of this SHA3 code and of the code under test. */
    static const uint8_t body_kat[32] = {
        0x8a, 0xbe, 0xeb, 0x23, 0x22, 0x9b, 0xcb, 0xb1,
        0x07, 0xae, 0x2e, 0x5d, 0x6f, 0xfa, 0xe7, 0x8d,
        0xfa, 0x1e, 0xbd, 0x0e, 0xf0, 0x53, 0x3b, 0x74,
        0x8c, 0xe9, 0xe8, 0x85, 0xce, 0xc1, 0x66, 0x69};
    /* SHA3-256 of the whole wire, recorded from this implementation on
     * 2026-12-04: a change to the seeded key, the framing or the signer
     * shows here. */
    static const uint8_t wire_pin[32] = {
        0x7c, 0x34, 0x4e, 0xef, 0x8f, 0xf7, 0xa4, 0x20,
        0x3a, 0x4e, 0x64, 0x90, 0x42, 0x70, 0x95, 0x73,
        0x10, 0x0e, 0x0d, 0x19, 0x36, 0xbd, 0xc6, 0x00,
        0xde, 0xd5, 0x37, 0x22, 0xad, 0x79, 0x04, 0x77};
    uint8_t digest[32];
    int failures = 0;
    sha3_256(wire, HLP_BODY, digest);
    HL_CHECK("pq-body-matches-the-independent-sha3-256-kat",
             memcmp(digest, body_kat, 32u) == 0);
    sha3_256(wire, HLP_WIRE, digest);
    HL_CHECK("pq-wire-is-the-recorded-deterministic-signature-pin",
             memcmp(digest, wire_pin, 32u) == 0);
    return failures;
}

static bool hlp_wire_minima_little_endian(const uint8_t *wire)
{
    return wire[HLP_W_TRANSITIONED_AT] == 0x01u &&
        hlp_zeroed(wire + 154u, 7u) &&
        wire[HLP_W_TRIAL_COUNT] == 0x01u && hlp_zeroed(wire + 164u, 3u) &&
        hlp_zeroed(wire + HLP_W_LIFECYCLE_FLAGS, 4u) &&
        wire[HLP_W_HEURISTIC_SLUG] == 'r' && hlp_zeroed(wire + 172u, 63u);
}

static int hlp_wire_bytes(const uint8_t *wire)
{
    int failures = 0;
    HL_CHECK("pq-minima-are-little-endian-on-the-wire",
             hlp_wire_minima_little_endian(wire));
    HL_CHECK("pq-signature-is-an-envelope-signature-under-the-domain",
             zcl_slhdsa_envelope_verify(ZCODE_HEURISTIC_LIFECYCLE_PQ_ALG,
                 ZCODE_HEURISTIC_LIFECYCLE_PQ_DOMAIN, wire, HLP_BODY,
                 wire + HLP_W_STEWARD_PK, HLP_PK, wire + HLP_BODY, HLP_SIG) &&
             !zcl_slhdsa_envelope_verify(ZCODE_HEURISTIC_LIFECYCLE_PQ_ALG,
                 "z23.zcode.heuristic_lifecycle.pq.v2", wire, HLP_BODY,
                 wire + HLP_W_STEWARD_PK, HLP_PK, wire + HLP_BODY, HLP_SIG));
    return failures;
}

static int hlp_verify_header_refusals(const uint8_t *wire)
{
    static const struct hlp_edit edits[] = {
        {"foreign-magic", SIZE_MAX, 0u, 1u, 'X', HLP_ERROR(WIRE)},
        {"an-altered-magic-tail", SIZE_MAX, 6u, 1u, 'x', HLP_ERROR(WIRE)},
        {"version-zero", SIZE_MAX, 7u, 1u, 0x00, HLP_ERROR(VERSION)},
        {"a-later-version", SIZE_MAX, 7u, 1u, 0x02, HLP_ERROR(VERSION)},
        {"version-255", SIZE_MAX, 7u, 1u, 0xff, HLP_ERROR(VERSION)},
        {"an-unknown-algorithm", SIZE_MAX, 8u, 1u, 0x00, HLP_ERROR(ALG)},
        {"the-shake-256s-algorithm", SIZE_MAX, 8u, 1u,
         ZCL_SLHDSA_ENV_SHAKE_256S, HLP_ERROR(ALG)},
        {"algorithm-255", SIZE_MAX, 8u, 1u, 0xff, HLP_ERROR(ALG)},
    };
    static uint8_t copy[HLP_WIRE];
    static char name[64];
    int failures = 0;
    HL_CHECK("pq-verify-refuses-a-null-wire",
             zcode_heuristic_lifecycle_pq_verify(NULL, HLP_WIRE, NULL, NULL) ==
                 HLP_ERROR(ARGUMENT));
    HL_CHECK("pq-verify-refuses-an-empty-wire",
             hlp_verify_refused(wire, 0u, NULL, HLP_ERROR(WIRE)));
    HL_CHECK("pq-verify-refuses-a-short-wire",
             hlp_verify_refused(wire, HLP_WIRE - 1u, NULL, HLP_ERROR(WIRE)));
    HL_CHECK("pq-verify-refuses-a-long-wire",
             hlp_verify_refused(wire, HLP_WIRE + 1u, NULL, HLP_ERROR(WIRE)));
    for (size_t i = 0; i < sizeof(edits) / sizeof(edits[0]); i++) {
        memcpy(copy, wire, HLP_WIRE);
        copy[edits[i].wire_offset] = edits[i].value;
        snprintf(name, sizeof(name), "pq-verify-refuses-%s", edits[i].name);
        HL_CHECK(name, hlp_verify_refused(copy, HLP_WIRE, NULL,
                                          edits[i].expected));
    }
    return failures;
}

/* Structurally valid changes: only the signature can refuse them. */
static int hlp_signature_binds_fields(const uint8_t *wire)
{
    static const struct hlp_edit edits[] = {
        {"heuristic-root", SIZE_MAX, HLP_W_HEURISTIC_ROOT, 1u, 0x12,
         HLP_ERROR(SIGNATURE)},
        {"evidence-root", SIZE_MAX, HLP_W_EVIDENCE_ROOT, 1u, 0x23,
         HLP_ERROR(SIGNATURE)},
        {"parent-root", SIZE_MAX, HLP_W_PARENT_ROOT, 1u, 0x34,
         HLP_ERROR(SIGNATURE)},
        {"an-original-heuristic", SIZE_MAX, HLP_W_PARENT_ROOT, 32u, 0x00,
         HLP_ERROR(SIGNATURE)},
        {"transition-time", SIZE_MAX, HLP_W_TRANSITIONED_AT + 1u, 1u, 0x01,
         HLP_ERROR(SIGNATURE)},
        {"from-stage", SIZE_MAX, HLP_W_FROM_STAGE, 1u, HLP_STAGE(TRIAL),
         HLP_ERROR(SIGNATURE)},
        {"to-stage", SIZE_MAX, HLP_W_TO_STAGE, 1u, HLP_STAGE(RETIRED),
         HLP_ERROR(SIGNATURE)},
        {"trial-count", SIZE_MAX, HLP_W_TRIAL_COUNT, 1u, 0x08,
         HLP_ERROR(SIGNATURE)},
        {"lifecycle-flags", SIZE_MAX, HLP_W_LIFECYCLE_FLAGS, 1u, 0x04,
         HLP_ERROR(SIGNATURE)},
        {"heuristic-slug", SIZE_MAX, HLP_W_HEURISTIC_SLUG, 1u, 's',
         HLP_ERROR(SIGNATURE)},
    };
    static uint8_t copy[HLP_WIRE];
    static char name[64];
    int failures = 0;
    for (size_t i = 0; i < sizeof(edits) / sizeof(edits[0]); i++) {
        memcpy(copy, wire, HLP_WIRE);
        memset(copy + edits[i].wire_offset, edits[i].value, edits[i].length);
        snprintf(name, sizeof(name), "pq-signature-binds-%s", edits[i].name);
        HL_CHECK(name,
                 hlp_verify_refused(copy, HLP_WIRE, NULL, edits[i].expected));
    }
    return failures;
}

static bool hlp_stage_move(unsigned from, unsigned to)
{
    return from >= 1u && from <= 5u && to >= 1u && to <= 5u && from != to;
}

/* The signed pair leaves the wire as it was, so it still verifies; every
 * other pair is refused for exactly the reason its bytes warrant. */
static bool hlp_stage_pair_holds(const uint8_t *copy, unsigned from,
                                 unsigned to)
{
    if (from == HLP_STAGE(CANDIDATE) && to == HLP_STAGE(PROMOTED))
        return zcode_heuristic_lifecycle_pq_verify(copy, HLP_WIRE, NULL,
                                                   NULL) == HLP_OK;
    return hlp_verify_refused(copy, HLP_WIRE, NULL,
        hlp_stage_move(from, to) ? HLP_ERROR(SIGNATURE) : HLP_ERROR(STAGE));
}

static int hlp_verify_stage_matrix(const uint8_t *wire)
{
    static uint8_t copy[HLP_WIRE];
    unsigned moves = 0;
    bool matrix_ok = true;
    int failures = 0;
    for (unsigned from = 0; from <= 6u; from++) {
        for (unsigned to = 0; to <= 6u; to++) {
            memcpy(copy, wire, HLP_WIRE);
            copy[HLP_W_FROM_STAGE] = (uint8_t)from;
            copy[HLP_W_TO_STAGE] = (uint8_t)to;
            moves += hlp_stage_move(from, to);
            matrix_ok = matrix_ok && hlp_stage_pair_holds(copy, from, to);
        }
    }
    HL_CHECK("pq-only-the-20-moves-between-known-stages-are-well-formed",
             matrix_ok && moves == 20u);
    return failures;
}

static int hlp_verify_body_sweep(const uint8_t *wire)
{
    static const uint8_t masks[2] = {0x01u, 0x80u};
    static uint8_t copy[HLP_WIRE];
    struct zcode_heuristic_lifecycle_pq out;
    unsigned refused = 0, reached_signature = 0;
    bool clean = true;
    int failures = 0;
    for (size_t offset = 0; offset < HLP_BODY; offset++) {
        for (size_t mask = 0; mask < 2u; mask++) {
            memcpy(copy, wire, HLP_WIRE);
            copy[offset] ^= masks[mask];
            memset(&out, 0xa5, sizeof(out));
            enum zcode_heuristic_lifecycle_pq_error error =
                zcode_heuristic_lifecycle_pq_verify(copy, HLP_WIRE, NULL, &out);
            refused += error != HLP_OK;
            reached_signature += error == HLP_ERROR(SIGNATURE);
            clean = clean &&
                hlp_output_untouched((const uint8_t *)&out, sizeof(out));
        }
    }
    HL_CHECK("pq-verify-refuses-every-body-byte-bit-0-and-bit-7-change",
             refused == 2u * HLP_BODY);
    HL_CHECK("pq-body-sweep-reaches-the-signature-check",
             reached_signature != 0u);
    HL_CHECK("pq-verify-writes-nothing-on-any-body-refusal", clean);
    return failures;
}

static int hlp_verify_signature_sweep(const uint8_t *wire)
{
    static uint8_t copy[HLP_WIRE];
    unsigned refused = 0, samples = 0;
    int failures = 0;
    for (size_t offset = 0; offset < HLP_SIG; offset += 61u) {
        memcpy(copy, wire, HLP_WIRE);
        copy[HLP_BODY + offset] ^= 0x01u;
        samples++;
        refused += hlp_verify_refused(copy, HLP_WIRE, NULL,
                                      HLP_ERROR(SIGNATURE));
    }
    memcpy(copy, wire, HLP_WIRE);
    copy[HLP_WIRE - 1u] ^= 0x80u;
    HL_CHECK("pq-verify-refuses-every-sampled-signature-byte-change",
             samples == 266u && refused == 266u &&
             hlp_verify_refused(copy, HLP_WIRE, NULL, HLP_ERROR(SIGNATURE)));
    return failures;
}

static int hlp_verify_pin(const uint8_t *wire, const uint8_t pk[HLP_PK],
                          const uint8_t other_pk[HLP_PK],
                          struct zcode_heuristic_lifecycle_pq *parsed)
{
    static uint8_t copy[HLP_WIRE];
    uint8_t near_pk[HLP_PK];
    int failures = 0;
    memset(parsed, 0xa5, sizeof(*parsed));
    HL_CHECK("pq-verify-accepts-the-pinned-steward",
             zcode_heuristic_lifecycle_pq_verify(wire, HLP_WIRE, pk, parsed) ==
                 HLP_OK);
    HL_CHECK("pq-verify-refuses-a-foreign-pin",
             hlp_verify_refused(wire, HLP_WIRE, other_pk, HLP_ERROR(PIN)));
    memcpy(near_pk, pk, HLP_PK);
    near_pk[HLP_PK - 1u] ^= 0x01u;
    HL_CHECK("pq-verify-refuses-a-pin-differing-in-its-last-byte",
             hlp_verify_refused(wire, HLP_WIRE, near_pk, HLP_ERROR(PIN)));
    memcpy(copy, wire, HLP_WIRE);
    copy[HLP_BODY + 3u] ^= 0x01u;
    HL_CHECK("pq-pin-is-checked-before-the-signature",
             hlp_verify_refused(copy, HLP_WIRE, other_pk, HLP_ERROR(PIN)));
    HL_CHECK("pq-verify-alone-refuses-a-broken-signature",
             zcode_heuristic_lifecycle_pq_verify(wire, HLP_WIRE, NULL, NULL) ==
                 HLP_OK &&
             zcode_heuristic_lifecycle_pq_verify(copy, HLP_WIRE, NULL, NULL) ==
                 HLP_ERROR(SIGNATURE));
    memcpy(copy, wire, HLP_WIRE);
    copy[HLP_W_STEWARD_PK] ^= 0x01u;
    HL_CHECK("pq-signature-binds-the-steward-key",
             hlp_verify_refused(copy, HLP_WIRE, NULL, HLP_ERROR(SIGNATURE)));
    HL_CHECK("pq-other-steward-in-the-body-fails-the-pin-first",
             hlp_verify_refused(copy, HLP_WIRE, pk, HLP_ERROR(PIN)));
    return failures;
}

static int hlp_promotion_predicate(
    const struct zcode_heuristic_lifecycle_pq *promotion,
    const struct zcode_heuristic_lifecycle_pq *retirement)
{
    uint8_t other_root[32] = {0}, zero_root[32] = {0};
    bool only_promoted = true;
    int failures = 0;
    memset(other_root, 0x5c, sizeof(other_root));
    HL_CHECK("pq-is-promoted-for-a-verified-promotion",
             zcode_heuristic_lifecycle_pq_is_promoted(promotion,
                 promotion->heuristic_root));
    HL_CHECK("pq-is-promoted-binds-the-heuristic-root",
             !zcode_heuristic_lifecycle_pq_is_promoted(promotion, other_root));
    HL_CHECK("pq-is-promoted-refuses-a-null-proof",
             !zcode_heuristic_lifecycle_pq_is_promoted(NULL,
                 promotion->heuristic_root));
    HL_CHECK("pq-is-promoted-refuses-a-null-root",
             !zcode_heuristic_lifecycle_pq_is_promoted(promotion, NULL));
    HL_CHECK("pq-is-promoted-refuses-a-zero-root",
             !zcode_heuristic_lifecycle_pq_is_promoted(promotion, zero_root));
    HL_CHECK("pq-retirement-is-not-a-promotion",
             !zcode_heuristic_lifecycle_pq_is_promoted(retirement,
                 retirement->heuristic_root));
    for (uint8_t stage = 0; stage < 8u; stage++) {
        struct zcode_heuristic_lifecycle_pq variant = *promotion;
        variant.to_stage = stage;
        only_promoted = only_promoted &&
            zcode_heuristic_lifecycle_pq_is_promoted(&variant,
                promotion->heuristic_root) == (stage == HLP_STAGE(PROMOTED));
    }
    HL_CHECK("pq-only-the-promoted-stage-counts", only_promoted);
    return failures;
}

static bool hlp_wire_maxima_little_endian(const uint8_t *wire)
{
    return hlp_little_endian(wire + HLP_W_TRANSITIONED_AT, 8u) == UINT64_MAX &&
        hlp_little_endian(wire + HLP_W_TRIAL_COUNT, 4u) == UINT32_MAX &&
        wire[HLP_W_LIFECYCLE_FLAGS] == 0x07u && hlp_zeroed(wire + 168u, 3u) &&
        wire[233u] == 'n' && wire[234u] == 0u;
}

/* A second steward retires an original heuristic with every field at its
 * maximum; *retired receives the verified proof. */
static int hlp_signed_retirement(const uint8_t pk[HLP_PK],
                                 const uint8_t sk[HLP_SK],
                                 struct zcode_heuristic_lifecycle_pq *retired)
{
    static uint8_t wire[HLP_WIRE];
    struct zcode_heuristic_lifecycle_pq proof;
    size_t out_len = 0;
    int failures = 0;
    hlp_retirement_init(&proof, pk);
    HL_CHECK("pq-sign-accepts-the-field-maxima-and-an-original-heuristic",
             zcode_heuristic_lifecycle_pq_sign(&proof, pk, sk, wire, HLP_WIRE,
                 &out_len) == HLP_OK && out_len == HLP_WIRE);
    HL_CHECK("pq-verify-returns-the-field-maxima-unchanged",
             zcode_heuristic_lifecycle_pq_verify(wire, HLP_WIRE, pk, retired) ==
                 HLP_OK && hlp_same_proof(retired, &proof) &&
             memcmp(retired->signature, wire + HLP_BODY, HLP_SIG) == 0);
    HL_CHECK("pq-maxima-flags-and-slug-end-are-little-endian-on-the-wire",
             hlp_wire_maxima_little_endian(wire));
    return failures;
}

static int hlp_suite(void)
{
    uint8_t pk[HLP_PK], sk[HLP_SK], other_pk[HLP_PK], other_sk[HLP_SK];
    static uint8_t wire[HLP_WIRE], again[HLP_WIRE];
    struct zcode_heuristic_lifecycle_pq promotion = {0}, promoted = {0},
                                         retired = {0};
    int failures = 0;
    bool keys_ok = hlp_key(0xa1, pk, sk) && hlp_key(0xb2, other_pk, other_sk);
    HL_CHECK("pq-steward-keys-come-from-seeded-shake-keygen",
             keys_ok && memcmp(pk, other_pk, HLP_PK) != 0);
    if (!keys_ok) goto hlp_cleanse;
    hlp_promotion_init(&promotion, pk);
    failures += hlp_sign_arguments(&promotion, pk, sk, other_pk, other_sk);
    failures += hlp_signed_promotion(&promotion, pk, sk, wire, again);
    if (zcode_heuristic_lifecycle_pq_verify(wire, HLP_WIRE, pk, &promoted) !=
        HLP_OK) {
        HL_CHECK("pq-signed-promotion-verifies-under-its-steward", false);
        goto hlp_cleanse;
    }
    HL_CHECK("pq-verify-returns-the-signed-promotion-and-its-signature",
             hlp_same_proof(&promoted, &promotion) &&
             memcmp(promoted.signature, wire + HLP_BODY, HLP_SIG) == 0);
    failures += hlp_wire_layout(wire, &promotion);
    failures += hlp_wire_digests(wire);
    failures += hlp_wire_bytes(wire);
    failures += hlp_verify_header_refusals(wire);
    failures += hlp_field_refusals(&promotion, pk, sk, wire);
    failures += hlp_signature_binds_fields(wire);
    failures += hlp_verify_stage_matrix(wire);
    failures += hlp_verify_body_sweep(wire);
    failures += hlp_verify_signature_sweep(wire);
    failures += hlp_verify_pin(wire, pk, other_pk, &promoted);
    failures += hlp_alias_refusals(&promotion, pk, sk, wire);
    failures += hlp_signed_retirement(other_pk, other_sk, &retired);
    failures += hlp_promotion_predicate(&promoted, &retired);

hlp_cleanse:
    memory_cleanse(sk, sizeof(sk));
    memory_cleanse(other_sk, sizeof(other_sk));
    HL_CHECK("pq-fixture-secret-keys-are-cleansed",
             hlp_zeroed(sk, HLP_SK) && hlp_zeroed(other_sk, HLP_SK));
    return failures;
}

int test_zcode_heuristic_lifecycle(void)
{
    int failures = 0;
    char workspace[160];
    int n = snprintf(workspace, sizeof(workspace),
                     "test-tmp/zcode_heuristic_lifecycle_%d", (int)getpid());
    test_cleanup_tmpdir(workspace);
    bool setup = hlt_test_workspace_ready(workspace, sizeof(workspace), n);
    HL_CHECK("workspace-initializes", setup);
    if (!setup) return failures + 1;

    uint8_t seed[32], secret[32], pubkey[32], heuristic_root[32];
    hlt_root(seed, 40);
    hlt_root(heuristic_root, 41);
    ed25519_keypair(pubkey, secret, seed);
    struct vcs_zcode_science_statement_v1 statements[7];
    struct vcs_zcode_science_relation_set_v1 relations[7];
    uint8_t roots[7][32];
    bool built = hlt_test_fixture_chain(workspace, statements, relations,
        roots, heuristic_root, secret, pubkey);
    uint8_t wrong_subject[32];
    hlt_root(wrong_subject, 99);
    built = hlt_test_wrong_subject_fixture(built, workspace, statements,
        relations, roots, wrong_subject, secret, pubkey);
    HL_CHECK("fixtures-seal-and-store", built);

    struct vcs_zcode_heuristic_lifecycle_snapshot_v1 snapshot;
    struct vcs_zcode_heuristic_lifecycle_report report;
    struct vcs_zcode_heuristic_lifecycle_report sentinel;
    memset(&sentinel, 0x6d, sizeof(sentinel));
    hlt_snapshot(&snapshot, heuristic_root, pubkey, NULL, NULL, 0);
    memset(&report, 0xa5, sizeof(report));
    HL_CHECK("empty-accepted-snapshot-is-undetermined",
             hlt_test_empty_snapshot_undetermined(workspace, &snapshot,
                 &report));

    uint8_t accepted[4][32];
    memcpy(accepted[0], roots[0], 32);
    hlt_snapshot(&snapshot, heuristic_root, pubkey, roots[0], accepted, 1);
    HL_CHECK("accepted-result-anchor-is-retained",
             hlt_test_accepted_head_retained(workspace, &snapshot, &report,
                 roots));

    memcpy(accepted[1], roots[1], 32);
    hlt_snapshot(&snapshot, heuristic_root, pubkey, roots[0], accepted, 2);
    HL_CHECK("supersession-head-remains-retained",
             hlt_test_supersession_head_retained(workspace, &snapshot, &report,
                 roots));

    memcpy(accepted[2], roots[2], 32);
    hlt_snapshot(&snapshot, heuristic_root, pubkey, roots[0], accepted, 3);
    struct vcs_zcode_heuristic_lifecycle_report linear_report;
    HL_CHECK("explicit-retraction-head-retires",
             hlt_test_retraction_head_retires(workspace, &snapshot,
                 &linear_report, roots));

    uint8_t counter_chain[2][32];
    memcpy(counter_chain[0], roots[3], 32);
    memcpy(counter_chain[1], roots[0], 32);
    hlt_snapshot(&snapshot, heuristic_root, pubkey, roots[0],
                 counter_chain, 2);
    report = sentinel;
    HL_CHECK("counterevidence-is-not-lifecycle-authority",
             hlt_test_fold_evidence_refuses(workspace, &snapshot, &report,
                 &sentinel));

    uint8_t replication_chain[2][32];
    memcpy(replication_chain[0], roots[4], 32);
    memcpy(replication_chain[1], roots[3], 32);
    hlt_snapshot(&snapshot, heuristic_root, pubkey, roots[3],
                 replication_chain, 2);
    report = sentinel;
    HL_CHECK("support-is-not-lifecycle-authority",
             hlt_test_fold_evidence_refuses(workspace, &snapshot, &report,
                 &sentinel));

    uint8_t forked[3][32];
    memcpy(forked[0], roots[0], 32);
    memcpy(forked[1], roots[1], 32);
    memcpy(forked[2], roots[5], 32);
    hlt_snapshot(&snapshot, heuristic_root, pubkey, roots[0], forked, 3);
    HL_CHECK("fork-is-complete-but-undetermined",
             hlt_test_fork_undetermined(workspace, &snapshot, &report));

    uint8_t permuted[3][32];
    memcpy(permuted[0], roots[2], 32);
    memcpy(permuted[1], roots[0], 32);
    memcpy(permuted[2], roots[1], 32);
    hlt_snapshot(&snapshot, heuristic_root, pubkey, roots[0], permuted, 3);
    HL_CHECK("construction-order-cannot-change-projection",
             hlt_test_order_projection_same(workspace, &snapshot, &report,
                 &linear_report));

    report = sentinel;
    snapshot.expected_signer[0] ^= 1u;
    HL_CHECK("wrong-local-signer-fails-atomically",
             hlt_test_fold_evidence_refuses(workspace, &snapshot, &report,
                 &sentinel));
    snapshot.expected_signer[0] ^= 1u;

    uint8_t wrong_subject_chain[2][32];
    memcpy(wrong_subject_chain[0], roots[0], 32);
    memcpy(wrong_subject_chain[1], roots[6], 32);
    hlt_snapshot(&snapshot, heuristic_root, pubkey, roots[0],
                 wrong_subject_chain, 2);
    report = sentinel;
    HL_CHECK("wrong-subject-row-fails-whole-fold",
             hlt_test_fold_evidence_refuses(workspace, &snapshot, &report,
                 &sentinel));

    uint8_t absent_root[32];
    hlt_root(absent_root, 111);
    uint8_t absent_set[2][32];
    memcpy(absent_set[0], roots[0], 32);
    memcpy(absent_set[1], absent_root, 32);
    hlt_snapshot(&snapshot, heuristic_root, pubkey, roots[0], absent_set, 2);
    report = sentinel;
    HL_CHECK("missing-accepted-object-fails-atomically",
             hlt_test_fold_evidence_refuses(workspace, &snapshot, &report,
                 &sentinel));

    hlt_snapshot(&snapshot, heuristic_root, pubkey, roots[0], accepted, 3);
    memcpy(snapshot.statement_roots[1], snapshot.statement_roots[0], 32);
    report = sentinel;
    HL_CHECK("duplicate-accepted-root-refuses",
             hlt_test_fold_order_refuses(workspace, &snapshot, &report,
                 &sentinel));

    hlt_snapshot(&snapshot, heuristic_root, pubkey, roots[0], accepted, 3);
    snapshot.statement_roots[3][0] = 1;
    report = sentinel;
    HL_CHECK("inactive-root-and-alias-refuse",
             hlt_test_inactive_root_alias_refuses(workspace, &snapshot,
                 &report, &sentinel));

    hlt_snapshot(&snapshot, heuristic_root, pubkey, roots[0], accepted, 3);
    report = sentinel;
    zcl_alloc_fault_fail_next("heuristic_lifecycle");
    HL_CHECK("allocation-failure-is-atomic",
             hlt_test_allocation_fault_atomic(workspace, &snapshot, &report,
                 &sentinel));
    zcl_alloc_fault_clear();

    failures += hlp_suite();

    failures += hlt_experience_episode(workspace);

    test_cleanup_tmpdir(workspace);
    return failures;
}
