/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: validate, preserve, and retrieve one exact agent experience. */
#include "services/experience_compilation_service.h"

#include "base/bytes.h"
#include "base/checked.h"
#include "base/serialize_le.h"
#include "crypto/sha3.h"
#include "util/log_macros.h"
#include "vcs/vcs_object.h"

#include <stdlib.h>
#include <string.h>

static enum zcl_experience_compilation_error experience_fail(
    enum zcl_experience_compilation_error error, const char *detail)
{
    LOG_ERROR("experience.compile", "experience compilation refused: %s (%s)",
              zcl_experience_compilation_error_string(error), detail);
    return error;
}

static bool experience_root_equal(const uint8_t left[32],
                                  const uint8_t right[32])
{
    return memcmp(left, right, 32) == 0;
}

static bool experience_memory_overlaps(const void *left, size_t left_size,
                                       const void *right, size_t right_size)
{
    uintptr_t left_address = (uintptr_t)left;
    uintptr_t right_address = (uintptr_t)right;
    if (left_address > UINTPTR_MAX - left_size ||
        right_address > UINTPTR_MAX - right_size)
        return true;
    return left_address < right_address + right_size &&
           right_address < left_address + left_size;
}

static bool experience_bounded_len(const char *text, size_t max_len,
                                   size_t *out_len)
{
    if (!text || !out_len) return false;
    size_t length = 0;
    while (length <= max_len && text[length]) length++;
    if (length == 0 || length > max_len) return false;
    *out_len = length;
    return true;
}

static bool experience_workspace_size(const char *workspace, size_t *bytes)
{
    size_t length = 0;
    if (!experience_bounded_len(workspace, 4096u, &length)) return false;
    *bytes = length + 1u;
    return true;
}

#define EXPERIENCE_ARRAY_BYTES(count_, item_size_)                       \
    ((count_) > SIZE_MAX / (item_size_) ? SIZE_MAX :                    \
     (count_) * (item_size_))
#define EXPERIENCE_INPUT_OVERLAPS(pointer, count) \
    experience_memory_overlaps(out, out_size, (pointer), (count))

static bool experience_ptr_overlaps(const void *out, size_t out_size,
                                    const void *ptr, size_t bytes)
{
    return ptr && bytes != 0 &&
        experience_memory_overlaps(out, out_size, ptr, bytes);
}

static bool experience_output_aliases_context(
    const struct zcl_experience_episode_v1 *episode,
    const void *out, size_t out_size, size_t workspace_bytes)
{
    if (experience_ptr_overlaps(out, out_size, episode, sizeof(*episode)) ||
        experience_ptr_overlaps(out, out_size, episode->workspace,
                                workspace_bytes) ||
        experience_ptr_overlaps(out, out_size, episode->story,
                                sizeof(*episode->story)) ||
        experience_ptr_overlaps(out, out_size, episode->task,
                                sizeof(*episode->task)) ||
        experience_ptr_overlaps(out, out_size, episode->agent_context,
                                sizeof(*episode->agent_context)) ||
        experience_ptr_overlaps(out, out_size, episode->focus,
                                sizeof(*episode->focus)))
        return true;
    return episode->story && experience_ptr_overlaps(
        out, out_size, episode->story->events,
        EXPERIENCE_ARRAY_BYTES(episode->story->event_count,
                               sizeof(*episode->story->events)));
}

static bool experience_output_aliases_provenance(
    const struct zcl_experience_episode_v1 *episode,
    const void *out, size_t out_size, size_t workspace_bytes)
{
    if (experience_output_aliases_context(episode, out, out_size,
                                          workspace_bytes))
        return true;
    return experience_ptr_overlaps(
            out, out_size, episode->claim_roots,
            EXPERIENCE_ARRAY_BYTES(episode->claim_count, 32u)) ||
        experience_ptr_overlaps(out, out_size, episode->work_receipt,
                                sizeof(*episode->work_receipt)) ||
        experience_ptr_overlaps(out, out_size, episode->specialist_report,
                                sizeof(*episode->specialist_report)) ||
        experience_ptr_overlaps(out, out_size, episode->heuristic,
                                sizeof(*episode->heuristic)) ||
        experience_ptr_overlaps(
            out, out_size, episode->parents,
            EXPERIENCE_ARRAY_BYTES(episode->parent_count,
                                   sizeof(*episode->parents)));
}

static bool experience_output_aliases_science(
    const struct zcl_experience_episode_v1 *episode,
    const void *out, size_t out_size)
{
    return experience_ptr_overlaps(out, out_size, episode->attention_bid,
                                   sizeof(*episode->attention_bid)) ||
        experience_ptr_overlaps(out, out_size, episode->relations,
                                sizeof(*episode->relations)) ||
        experience_ptr_overlaps(out, out_size, episode->statement,
                                sizeof(*episode->statement)) ||
        experience_ptr_overlaps(out, out_size, episode->local_acceptance,
                                sizeof(*episode->local_acceptance)) ||
        experience_ptr_overlaps(out, out_size, episode->outcome_predicate,
                                sizeof(*episode->outcome_predicate)) ||
        experience_ptr_overlaps(out, out_size, episode->benchmark_action,
                                sizeof(*episode->benchmark_action)) ||
        experience_ptr_overlaps(out, out_size, episode->replication_acceptance,
                                sizeof(*episode->replication_acceptance));
}
#undef EXPERIENCE_INPUT_OVERLAPS
#undef EXPERIENCE_ARRAY_BYTES

static bool experience_output_aliases(
    const struct zcl_experience_episode_v1 *episode,
    const void *out, size_t out_size, size_t workspace_bytes)
{
    return experience_output_aliases_provenance(
            episode, out, out_size, workspace_bytes) ||
        experience_output_aliases_science(episode, out, out_size);
}

static bool experience_store_receipt(
    const char *workspace, const struct vcs_zcode_work_receipt_v1 *receipt,
    uint8_t root[32])
{
    uint8_t wire[VCS_ZCODE_WORK_RECEIPT_WIRE_BYTES];
    if (vcs_zcode_work_receipt_serialize(receipt, wire) != VCS_ZCODE_DEV_OK ||
        vcs_zcode_work_receipt_id(receipt, root) != VCS_ZCODE_DEV_OK ||
        !vcs_object_put_addressed(workspace, root, wire, sizeof(wire))) {
        LOG_ERROR("experience.compile", "Could not prepare or save the work receipt; check workspace storage and retry");
        return false;
    }
    uint8_t *loaded = NULL;
    size_t loaded_len = 0;
    struct vcs_zcode_work_receipt_v1 parsed;
    uint8_t checked[32];
    bool ok = vcs_object_load_raw_bounded(
                  workspace, root, sizeof(wire), &loaded, &loaded_len) == 0 &&
        loaded_len == sizeof(wire) &&
        vcs_zcode_work_receipt_parse(loaded, loaded_len, &parsed) ==
            VCS_ZCODE_DEV_OK &&
        vcs_zcode_work_receipt_id(&parsed, checked) == VCS_ZCODE_DEV_OK &&
        experience_root_equal(root, checked) &&
        vcs_zcode_work_receipt_verify(&parsed, receipt->signer_pubkey) ==
            VCS_ZCODE_DEV_OK;
    free(loaded);
    if (!ok)
        LOG_ERROR("experience.compile", "The saved work receipt could not be verified; check workspace storage before retrying");
    return ok;
}

static bool experience_store_report(
    const char *workspace,
    const struct vcs_zcode_specialist_report_v1 *report, uint8_t root[32])
{
    uint8_t wire[VCS_ZCODE_SPECIALIST_REPORT_WIRE_BYTES];
    if (vcs_zcode_specialist_report_serialize(report, wire) !=
            VCS_ZCODE_FOCUS_OK ||
        vcs_zcode_specialist_report_root(report, root) !=
            VCS_ZCODE_FOCUS_OK ||
        !vcs_object_put_addressed(workspace, root, wire, sizeof(wire))) {
        LOG_ERROR("experience.compile", "specialist report CAS write failed");
        return false;
    }
    uint8_t *loaded = NULL;
    size_t loaded_len = 0;
    struct vcs_zcode_specialist_report_v1 parsed;
    uint8_t checked[32];
    bool ok = vcs_object_load_raw_bounded(
                  workspace, root, sizeof(wire), &loaded, &loaded_len) == 0 &&
        loaded_len == sizeof(wire) &&
        vcs_zcode_specialist_report_parse(loaded, loaded_len, &parsed) ==
            VCS_ZCODE_FOCUS_OK &&
        vcs_zcode_specialist_report_root(&parsed, checked) ==
            VCS_ZCODE_FOCUS_OK &&
        experience_root_equal(root, checked);
    free(loaded);
    if (!ok)
        LOG_ERROR("experience.compile",
                  "specialist report CAS revalidation failed");
    return ok;
}

static bool experience_revalidate_science(
    const char *workspace, const uint8_t expected_signer[32],
    const uint8_t relations_root[32], const uint8_t statement_root[32])
{
    uint8_t *loaded_relations = NULL, *loaded_statement = NULL;
    size_t loaded_relations_len = 0, loaded_statement_len = 0;
    struct vcs_zcode_science_relation_set_v1 parsed_relations;
    struct vcs_zcode_science_statement_v1 parsed_statement;
    uint8_t checked_relations[32], checked_statement[32];
    bool ok = vcs_object_load_raw_bounded(
                  workspace, relations_root, VCS_ZCODE_SCIENCE_RELATION_SET_MAX_WIRE_BYTES,
                  &loaded_relations, &loaded_relations_len) == 0 &&
        vcs_object_load_raw_bounded(
                  workspace, statement_root, VCS_ZCODE_SCIENCE_STATEMENT_WIRE_BYTES,
                  &loaded_statement, &loaded_statement_len) == 0 &&
        vcs_zcode_science_relation_set_parse(
                  loaded_relations, loaded_relations_len,
                  &parsed_relations) == VCS_ZCODE_SCIENCE_OK &&
        vcs_zcode_science_relation_set_root(
                  &parsed_relations, checked_relations) ==
            VCS_ZCODE_SCIENCE_OK &&
        experience_root_equal(relations_root, checked_relations) &&
        loaded_statement_len == VCS_ZCODE_SCIENCE_STATEMENT_WIRE_BYTES &&
        vcs_zcode_science_statement_parse(
                  loaded_statement, loaded_statement_len,
                  &parsed_statement) == VCS_ZCODE_SCIENCE_OK &&
        vcs_zcode_science_statement_root(
                  &parsed_statement, checked_statement) ==
            VCS_ZCODE_SCIENCE_OK &&
        experience_root_equal(statement_root, checked_statement) &&
        vcs_zcode_science_statement_verify(
                  &parsed_statement, expected_signer) ==
            VCS_ZCODE_SCIENCE_OK &&
        vcs_zcode_science_statement_validate_relations(
                  &parsed_statement, &parsed_relations) ==
            VCS_ZCODE_SCIENCE_OK;
    free(loaded_relations);
    free(loaded_statement);
    if (!ok)
        LOG_ERROR("experience.compile", "science CAS revalidation failed");
    return ok;
}

static bool experience_store_science(
    const char *workspace,
    const struct vcs_zcode_science_relation_set_v1 *relations,
    const struct vcs_zcode_science_statement_v1 *statement,
    const uint8_t expected_signer[32], uint8_t relations_root[32],
    uint8_t statement_root[32])
{
    uint8_t relation_wire[VCS_ZCODE_SCIENCE_RELATION_SET_MAX_WIRE_BYTES];
    uint8_t statement_wire[VCS_ZCODE_SCIENCE_STATEMENT_WIRE_BYTES];
    size_t relation_len = 0;
    if (vcs_zcode_science_relation_set_serialize(
            relations, relation_wire, &relation_len) != VCS_ZCODE_SCIENCE_OK ||
        vcs_zcode_science_relation_set_root(relations, relations_root) !=
            VCS_ZCODE_SCIENCE_OK ||
        vcs_zcode_science_statement_validate_relations(statement, relations) !=
            VCS_ZCODE_SCIENCE_OK ||
        vcs_zcode_science_statement_verify(statement, expected_signer) !=
            VCS_ZCODE_SCIENCE_OK ||
        vcs_zcode_science_statement_serialize(statement, statement_wire) !=
            VCS_ZCODE_SCIENCE_OK ||
        vcs_zcode_science_statement_root(statement, statement_root) !=
            VCS_ZCODE_SCIENCE_OK ||
        !vcs_object_put_addressed(workspace, relations_root, relation_wire,
                                  relation_len) ||
        !vcs_object_put_addressed(workspace, statement_root, statement_wire,
                                  sizeof(statement_wire))) {
        LOG_ERROR("experience.compile", "science evidence CAS write failed");
        return false;
    }

    return experience_revalidate_science(workspace, expected_signer,
                                         relations_root, statement_root);
}

static enum zcl_experience_compilation_error experience_validate_story_focus(
    const struct zcl_experience_episode_v1 *episode,
    struct zcl_experience_compilation_v1 *result)
{
    if (!zcl_story_graph_v1_validate(episode->story) ||
        !zcl_story_graph_v1_root(episode->story, result->story_root) ||
        !experience_root_equal(result->story_root,
                               episode->focus->story_graph_root))
        return experience_fail(ZCL_EXPERIENCE_COMPILATION_STORY,
                               "graph is invalid or not the focused graph");
    if (vcs_zcode_focus_validate_for_context(
            episode->focus, episode->task, episode->agent_context,
            episode->claim_roots, episode->claim_count, true) !=
            VCS_ZCODE_FOCUS_OK ||
        vcs_zcode_focus_root(episode->focus, result->focus_root) !=
            VCS_ZCODE_FOCUS_OK)
        return experience_fail(ZCL_EXPERIENCE_COMPILATION_FOCUS,
                               "task, source, context, or generation moved");
    return ZCL_EXPERIENCE_COMPILATION_OK;
}

static enum zcl_experience_compilation_error experience_validate_report(
    const struct zcl_experience_episode_v1 *episode,
    struct zcl_experience_compilation_v1 *result, uint8_t expected_outcome)
{
    if (vcs_zcode_specialist_report_validate(
            episode->specialist_report) != VCS_ZCODE_FOCUS_OK ||
        vcs_zcode_specialist_report_root(
            episode->specialist_report, result->report_root) !=
                VCS_ZCODE_FOCUS_OK ||
        episode->specialist_report->status != expected_outcome ||
        !experience_root_equal(episode->specialist_report->focus_root,
                               result->focus_root) ||
        !experience_root_equal(episode->specialist_report->evidence_root,
                               result->receipt_root) ||
        !experience_root_equal(episode->specialist_report->result_root,
                               episode->work_receipt->output_root) ||
        !experience_root_equal(episode->specialist_report->specialist_root,
                               episode->work_receipt->signer_pubkey))
        return experience_fail(ZCL_EXPERIENCE_COMPILATION_REPORT,
                               "report does not describe the exact receipt");
    return ZCL_EXPERIENCE_COMPILATION_OK;
}

static enum zcl_experience_compilation_error experience_validate_observation(
    const struct zcl_experience_episode_v1 *episode,
    struct zcl_experience_compilation_v1 *result, uint8_t *expected_outcome)
{
    uint8_t task_root[32];
    if ((episode->work_receipt->status != VCS_ZCODE_WORK_PASS &&
         episode->work_receipt->status != VCS_ZCODE_WORK_FAIL) ||
        vcs_zcode_task_root(episode->task, task_root) != VCS_ZCODE_DEV_OK ||
        vcs_zcode_work_receipt_verify(
            episode->work_receipt,
            episode->work_receipt->signer_pubkey) != VCS_ZCODE_DEV_OK ||
        vcs_zcode_work_receipt_id(
            episode->work_receipt, result->receipt_root) != VCS_ZCODE_DEV_OK ||
        !experience_root_equal(task_root, episode->focus->task_root) ||
        !experience_root_equal(task_root,
                               episode->work_receipt->task_root) ||
        !experience_root_equal(episode->task->proof_policy_root,
                               episode->work_receipt->proof_policy_root) ||
        !experience_root_equal(episode->task->toolchain_capsule_root,
                         episode->work_receipt->toolchain_capsule_root))
        return experience_fail(ZCL_EXPERIENCE_COMPILATION_RECEIPT,
                               "signed work observation is stale or misbound");
    *expected_outcome = episode->work_receipt->status == VCS_ZCODE_WORK_PASS ?
        ZCL_ONTOLOGY_PROVED : ZCL_ONTOLOGY_DISPROVED;
    return experience_validate_report(episode, result, *expected_outcome);
}

static enum zcl_experience_compilation_error experience_validate_lesson(
    const struct zcl_experience_episode_v1 *episode,
    struct zcl_experience_compilation_v1 *result)
{
    if (episode->outcome_predicate &&
        !experience_root_equal(episode->attention_bid->evidence_root,
                               episode->statement->provenance_root))
        return experience_fail(ZCL_EXPERIENCE_COMPILATION_REPLICATION,
                               "attention bid moved from original result");
    if (episode->parent_count != episode->heuristic->parent_count ||
        vcs_zcode_attention_bid_verify_statement_with_lineage(
            episode->attention_bid, episode->heuristic, episode->parents,
            episode->parent_count, episode->focus, episode->statement,
            episode->local_acceptance->expected_signer) !=
                VCS_ZCODE_ATTENTION_OK ||
        vcs_zcode_heuristic_root(
            episode->heuristic, result->heuristic_root) !=
                VCS_ZCODE_ATTENTION_OK ||
        vcs_zcode_attention_bid_root(
            episode->attention_bid, result->bid_root) !=
                VCS_ZCODE_ATTENTION_OK ||
        !experience_root_equal(episode->heuristic->provenance_root,
                               result->receipt_root))
        return experience_fail(ZCL_EXPERIENCE_COMPILATION_HEURISTIC,
                               "proposal, lineage, focus, or receipt moved");
    if (vcs_zcode_science_relation_set_root(
            episode->relations, result->relations_root) !=
                VCS_ZCODE_SCIENCE_OK ||
        vcs_zcode_science_statement_root(
            episode->statement, result->statement_root) !=
                VCS_ZCODE_SCIENCE_OK ||
        vcs_zcode_science_statement_validate_relations(
            episode->statement, episode->relations) !=
                VCS_ZCODE_SCIENCE_OK ||
        !experience_root_equal(episode->statement->relations_root,
                               result->relations_root) ||
        !experience_root_equal(episode->local_acceptance->heuristic_root,
                               result->heuristic_root) ||
        !experience_root_equal(
            episode->local_acceptance->anchor_statement_root,
            result->statement_root))
        return experience_fail(ZCL_EXPERIENCE_COMPILATION_SCIENCE,
                               "statement, relations, or anchor moved");
    return ZCL_EXPERIENCE_COMPILATION_OK;
}

static enum zcl_experience_compilation_error experience_validate_predicate(
    const struct zcl_experience_episode_v1 *episode,
    struct zcl_experience_compilation_v1 *result)
{
    if (!episode->outcome_predicate)
        return ZCL_EXPERIENCE_COMPILATION_OK;
    if (episode->outcome_predicate->world != ZCL_ONTOLOGY_OPEN_WORLD ||
        episode->outcome_predicate->execution_tier !=
            ZCL_ONTOLOGY_TIER_EXACT ||
        !zcl_ontology_predicate_v1_root(
            episode->outcome_predicate, result->outcome_predicate_root) ||
        !experience_root_equal(episode->specialist_report->claim_root,
                               result->outcome_predicate_root))
        return experience_fail(ZCL_EXPERIENCE_COMPILATION_REPORT,
                               "report does not evaluate the predicate");
    bool focused = false;
    for (size_t i = 0; i < episode->claim_count; i++)
        if (experience_root_equal(episode->claim_roots[i],
                                  result->outcome_predicate_root))
            focused = true;
    if (!focused)
        return experience_fail(ZCL_EXPERIENCE_COMPILATION_FOCUS,
                               "outcome predicate is outside focus");
    return ZCL_EXPERIENCE_COMPILATION_OK;
}

static enum zcl_experience_compilation_error experience_capture(
    const struct zcl_experience_episode_v1 *episode,
    struct zcl_experience_compilation_v1 *result)
{
    if (!experience_store_receipt(
            episode->workspace, episode->work_receipt, result->receipt_root) ||
        !experience_store_report(episode->workspace,
            episode->specialist_report, result->report_root))
        return experience_fail(ZCL_EXPERIENCE_COMPILATION_CAS,
                               "episode evidence did not round-trip");
    uint8_t stored_heuristic[32], stored_bid[32];
    if (vcs_zcode_attention_store_pair(
            episode->workspace, episode->heuristic, episode->attention_bid,
            stored_heuristic, stored_bid) != VCS_ZCODE_ATTENTION_OK ||
        !experience_root_equal(stored_heuristic, result->heuristic_root) ||
        !experience_root_equal(stored_bid, result->bid_root))
        return experience_fail(ZCL_EXPERIENCE_COMPILATION_CAS,
                               "heuristic and bid did not round-trip");
    if (!experience_store_science(
            episode->workspace, episode->relations, episode->statement,
            episode->local_acceptance->expected_signer,
            result->relations_root, result->statement_root))
        return experience_fail(ZCL_EXPERIENCE_COMPILATION_CAS,
                               "science evidence did not round-trip");
    return ZCL_EXPERIENCE_COMPILATION_OK;
}

static enum zcl_experience_compilation_error experience_select(
    const struct zcl_experience_episode_v1 *episode, uint8_t expected_outcome,
    bool captured, struct zcl_experience_compilation_v1 *result)
{
    struct vcs_zcode_heuristic_lifecycle_report lifecycle;
    if (vcs_zcode_heuristic_lifecycle_fold(
            episode->workspace, episode->local_acceptance, &lifecycle) !=
            VCS_ZCODE_ATTENTION_OK || !lifecycle.complete)
        return experience_fail(ZCL_EXPERIENCE_COMPILATION_ACCEPTANCE,
                               "accepted lifecycle did not refold");
    result->captured = captured;
    result->outcome = expected_outcome;
    result->lifecycle_status = lifecycle.status;
    result->lifecycle_reason = lifecycle.reason;
    memcpy(result->acceptance_snapshot_root, lifecycle.snapshot_root, 32);
    if (!episode->outcome_predicate)
        return ZCL_EXPERIENCE_COMPILATION_OK;

    if (!vcs_build_action_v1_root_for_kind(
            VCS_BUILD_ACTION_KIND_BENCHMARK_V1,
            episode->benchmark_action, result->benchmark_action_root))
        return experience_fail(ZCL_EXPERIENCE_COMPILATION_REPLICATION,
                               "benchmark action is not canonical");
    struct vcs_zcode_heuristic_replication_report replication;
    enum vcs_zcode_attention_error attention_error =
        vcs_zcode_heuristic_replication_fold(
            episode->workspace, episode->heuristic,
            episode->benchmark_action, episode->replication_acceptance,
            episode->observed_at_unix, &replication);
    if (attention_error != VCS_ZCODE_ATTENTION_OK || !replication.complete)
        return experience_fail(ZCL_EXPERIENCE_COMPILATION_REPLICATION,
            vcs_zcode_attention_error_string(attention_error));
    result->replication_qualified = replication.qualified;
    result->replication_reason = replication.reason;
    result->replicated_count = replication.replicated_count;
    result->required_reproductions = replication.required_reproductions;
    memcpy(result->study_root, replication.study_root, 32);
    memcpy(result->original_result_root,
           replication.original_result_root, 32);
    memcpy(result->replication_snapshot_root, replication.snapshot_root, 32);

    size_t selected = SIZE_MAX;
    struct vcs_zcode_attention_qualified_report qualified;
    attention_error =
        vcs_zcode_attention_frontier_next_verified_with_lifecycle_and_replication(
            episode->workspace, episode->attention_bid, 1u,
            episode->heuristic, episode->parents, episode->parent_count,
            episode->statement, episode->local_acceptance,
            episode->benchmark_action, episode->replication_acceptance,
            episode->focus, episode->attention_bid->priority_policy_root,
            episode->local_acceptance->local_policy_root,
            episode->replication_acceptance->local_policy_root,
            episode->attention_bid->bid_evaluator_root,
            episode->local_acceptance->expected_signer,
            episode->observed_at_unix, &selected, 1u, &qualified);
    if (attention_error != VCS_ZCODE_ATTENTION_OK)
        return experience_fail(ZCL_EXPERIENCE_COMPILATION_ACCEPTANCE,
            vcs_zcode_attention_error_string(attention_error));
    result->lesson_relevant = replication.qualified &&
        qualified.choice.frontier.input_count == 1u &&
        qualified.choice.frontier.frontier_count == 1u &&
        qualified.choice.frontier.returned_count == 1u && selected == 0u;
    if (result->lesson_relevant) {
        memcpy(result->derived_rule_root,
               episode->heuristic->proposed_rule_root, 32);
        memcpy(result->expected_effect_root,
               episode->heuristic->expected_effect_root, 32);
    }
    return ZCL_EXPERIENCE_COMPILATION_OK;
}

const char *zcl_experience_compilation_error_string(
    enum zcl_experience_compilation_error error)
{
    switch (error) {
    case ZCL_EXPERIENCE_COMPILATION_OK: return "ok";
    case ZCL_EXPERIENCE_COMPILATION_NULL: return "null-or-empty-input";
    case ZCL_EXPERIENCE_COMPILATION_ALIAS: return "input-output-alias";
    case ZCL_EXPERIENCE_COMPILATION_STORY: return "story-binding-invalid";
    case ZCL_EXPERIENCE_COMPILATION_FOCUS: return "focus-binding-invalid";
    case ZCL_EXPERIENCE_COMPILATION_RECEIPT: return "receipt-invalid";
    case ZCL_EXPERIENCE_COMPILATION_REPORT: return "report-binding-invalid";
    case ZCL_EXPERIENCE_COMPILATION_HEURISTIC:
        return "heuristic-binding-invalid";
    case ZCL_EXPERIENCE_COMPILATION_SCIENCE:
        return "science-evidence-invalid";
    case ZCL_EXPERIENCE_COMPILATION_ACCEPTANCE:
        return "local-acceptance-invalid";
    case ZCL_EXPERIENCE_COMPILATION_REPLICATION:
        return "replication-acceptance-invalid";
    case ZCL_EXPERIENCE_COMPILATION_CAS: return "cas-revalidation-failed";
    case ZCL_EXPERIENCE_COMPILATION_PILOT: return "pilot-binding-invalid";
    case ZCL_EXPERIENCE_COMPILATION_OVERFLOW: return "arithmetic-overflow";
    default: return "unknown";
    }
}

static enum zcl_experience_compilation_error experience_validate_qualification(
    const struct zcl_experience_episode_v1 *episode,
    struct zcl_experience_compilation_v1 *out)
{
    bool scientific_any = episode->outcome_predicate ||
        episode->benchmark_action || episode->replication_acceptance ||
        episode->observed_at_unix != 0;
    bool scientific_all = episode->outcome_predicate &&
        episode->benchmark_action && episode->replication_acceptance &&
        episode->observed_at_unix > 0;
    if (scientific_any != scientific_all) {
        memset(out, 0, sizeof(*out));
        return experience_fail(ZCL_EXPERIENCE_COMPILATION_NULL,
                               "scientific qualification bundle incomplete");
    }
    if (episode->claim_count > VCS_ZCODE_FOCUS_MAX_CLAIMS ||
        episode->parent_count > VCS_ZCODE_HEURISTIC_MAX_PARENTS ||
        episode->story->event_count > ZCL_STORY_MAX_EVENTS) {
        memset(out, 0, sizeof(*out));
        return experience_fail(ZCL_EXPERIENCE_COMPILATION_FOCUS,
                               "bounded episode count exceeded");
    }
    return ZCL_EXPERIENCE_COMPILATION_OK;
}

static bool experience_invalid_arrays(
    const struct zcl_experience_episode_v1 *episode)
{
    return (episode->claim_count != 0 && !episode->claim_roots) ||
        (episode->parent_count != 0 && !episode->parents) ||
        (episode->parent_count == 0 && episode->parents);
}

static bool experience_required_fields_missing(
    const struct zcl_experience_episode_v1 *episode)
{
    return !episode->story || !episode->task || !episode->agent_context ||
        !episode->focus || !episode->work_receipt ||
        !episode->specialist_report || !episode->heuristic ||
        !episode->attention_bid || !episode->relations ||
        !episode->statement || !episode->local_acceptance ||
        experience_invalid_arrays(episode);
}

static enum zcl_experience_compilation_error experience_validate_fields(
    const struct zcl_experience_episode_v1 *episode,
    struct zcl_experience_compilation_v1 *out)
{
    if (experience_required_fields_missing(episode)) {
        memset(out, 0, sizeof(*out));
        return experience_fail(ZCL_EXPERIENCE_COMPILATION_NULL,
                               "required episode field absent");
    }
    return experience_validate_qualification(episode, out);
}

static enum zcl_experience_compilation_error experience_validate_inputs(
    const struct zcl_experience_episode_v1 *episode,
    struct zcl_experience_compilation_v1 *out)
{
    if (!out)
        return experience_fail(ZCL_EXPERIENCE_COMPILATION_NULL,
                               "output absent");
    if (!episode) {
        memset(out, 0, sizeof(*out));
        return experience_fail(ZCL_EXPERIENCE_COMPILATION_NULL,
                               "episode absent");
    }
    if (experience_memory_overlaps(out, sizeof(*out), episode,
                                   sizeof(*episode)))
        return experience_fail(ZCL_EXPERIENCE_COMPILATION_ALIAS,
                               "output overlaps episode shape");
    if (!episode->workspace || !episode->workspace[0]) {
        memset(out, 0, sizeof(*out));
        return experience_fail(ZCL_EXPERIENCE_COMPILATION_NULL,
                               "workspace absent");
    }
    size_t workspace_bytes = 0;
    if (!experience_workspace_size(episode->workspace, &workspace_bytes)) {
        memset(out, 0, sizeof(*out));
        return experience_fail(ZCL_EXPERIENCE_COMPILATION_NULL,
                               "workspace path is empty or unbounded");
    }
    enum zcl_experience_compilation_error field_error =
        experience_validate_fields(episode, out);
    if (field_error != ZCL_EXPERIENCE_COMPILATION_OK) return field_error;
    if (experience_output_aliases(episode, out, sizeof(*out), workspace_bytes))
        return experience_fail(ZCL_EXPERIENCE_COMPILATION_ALIAS,
                               "output overlaps episode input");
    memset(out, 0, sizeof(*out));

    return ZCL_EXPERIENCE_COMPILATION_OK;
}

static enum zcl_experience_compilation_error experience_evaluate_checked(
    const struct zcl_experience_episode_v1 *episode, bool capture,
    struct zcl_experience_compilation_v1 *out)
{
    enum zcl_experience_compilation_error input_error =
        experience_validate_inputs(episode, out);
    if (input_error != ZCL_EXPERIENCE_COMPILATION_OK) return input_error;

    struct zcl_experience_compilation_v1 result = {0};
    uint8_t expected_outcome = ZCL_ONTOLOGY_UNKNOWN;
    enum zcl_experience_compilation_error error =
        experience_validate_story_focus(episode, &result);
    if (error == ZCL_EXPERIENCE_COMPILATION_OK)
        error = experience_validate_observation(
            episode, &result, &expected_outcome);
    if (error == ZCL_EXPERIENCE_COMPILATION_OK)
        error = experience_validate_lesson(episode, &result);
    if (error == ZCL_EXPERIENCE_COMPILATION_OK)
        error = experience_validate_predicate(episode, &result);
    if (error == ZCL_EXPERIENCE_COMPILATION_OK && capture)
        error = experience_capture(episode, &result);
    if (error == ZCL_EXPERIENCE_COMPILATION_OK)
        error = experience_select(episode, expected_outcome, capture, &result);
    if (error != ZCL_EXPERIENCE_COMPILATION_OK) return error;
    *out = result;
    return ZCL_EXPERIENCE_COMPILATION_OK;
}

enum zcl_experience_compilation_error zcl_experience_compile(
    const struct zcl_experience_episode_v1 *episode,
    struct zcl_experience_compilation_v1 *out)
{
    return experience_evaluate_checked(episode, true, out);
}

/* ── Read-only verified knowledge reuse ──────────────────────────────── */

static bool reuse_root_set(const uint8_t root[32])
{
    static const uint8_t zero[32];
    return !experience_root_equal(root, zero);
}

bool zcl_experience_rule_root(const char *rule, size_t rule_len,
                              uint8_t out[32])
{
    if (!rule || !out || rule_len == 0 ||
        rule_len > ZCL_EXPERIENCE_REUSE_RULE_MAX)
        return false;
    static const char domain[] = ZCL_EXPERIENCE_RULE_ROOT_DOMAIN;
    uint8_t len_le[4];
    zcl_write_u32_le(len_le, (uint32_t)rule_len);
    struct sha3_256_ctx sha;
    sha3_256_init(&sha);
    sha3_256_write(&sha, (const uint8_t *)domain, sizeof(domain));
    sha3_256_write(&sha, len_le, sizeof(len_le));
    sha3_256_write(&sha, (const uint8_t *)rule, rule_len);
    sha3_256_finalize(&sha, out);
    return true;
}

static bool reuse_sort_applies(
    const char *const *applies_to, size_t applies_count,
    const char *sorted[ZCL_EXPERIENCE_REUSE_MAX_APPLIES],
    size_t lengths[ZCL_EXPERIENCE_REUSE_MAX_APPLIES])
{
    for (size_t i = 0; i < applies_count; i++) {
        size_t len = 0;
        if (!experience_bounded_len(applies_to[i],
                                    ZCL_EXPERIENCE_REUSE_APPLIES_LEN_MAX,
                                    &len)) {
            LOG_WARN("experience.reuse", "applies_to[%zu] is empty or overlong",
                     i);
            return false;
        }
        sorted[i] = applies_to[i];
        lengths[i] = len;
    }
    for (size_t i = 1; i < applies_count; i++) {
        const char *cur = sorted[i];
        size_t cur_len = lengths[i];
        size_t j = i;
        while (j > 0 && strcmp(sorted[j - 1u], cur) > 0) {
            sorted[j] = sorted[j - 1u];
            lengths[j] = lengths[j - 1u];
            j--;
        }
        sorted[j] = cur;
        lengths[j] = cur_len;
    }
    for (size_t i = 1; i < applies_count; i++) {
        if (strcmp(sorted[i - 1u], sorted[i]) == 0) {
            LOG_WARN("experience.reuse", "duplicate applies_to entry refused");
            return false;
        }
    }
    return true;
}

bool zcl_experience_applicability_root(const char *const *applies_to,
                                       size_t applies_count,
                                       uint8_t out[32])
{
    if (!out || !applies_to || applies_count == 0 ||
        applies_count > ZCL_EXPERIENCE_REUSE_MAX_APPLIES)
        return false;
    const char *sorted[ZCL_EXPERIENCE_REUSE_MAX_APPLIES];
    size_t lengths[ZCL_EXPERIENCE_REUSE_MAX_APPLIES];
    if (!reuse_sort_applies(applies_to, applies_count, sorted, lengths))
        return false; // raw-return-ok: reuse_sort_applies logs the failure

    static const char domain[] = ZCL_EXPERIENCE_APPLICABILITY_ROOT_DOMAIN;
    uint8_t count_le[4];
    zcl_write_u32_le(count_le, (uint32_t)applies_count);
    struct sha3_256_ctx sha;
    sha3_256_init(&sha);
    sha3_256_write(&sha, (const uint8_t *)domain, sizeof(domain));
    sha3_256_write(&sha, count_le, sizeof(count_le));
    for (size_t i = 0; i < applies_count; i++) {
        uint8_t len_le[4];
        zcl_write_u32_le(len_le, (uint32_t)lengths[i]);
        sha3_256_write(&sha, len_le, sizeof(len_le));
        sha3_256_write(&sha, (const uint8_t *)sorted[i], lengths[i]);
    }
    sha3_256_finalize(&sha, out);
    return true;
}

static bool reuse_applies_alias(
    const char *const *applies_to, size_t applies_count,
    const struct zcl_experience_reuse_view_v1 *view)
{
    if (!applies_to || applies_count == 0 ||
        applies_count > ZCL_EXPERIENCE_REUSE_MAX_APPLIES)
        return false;
    if (experience_memory_overlaps(view, sizeof(*view), applies_to,
                                   applies_count * sizeof(*applies_to)))
        return true;
    for (size_t i = 0; i < applies_count; i++) {
        size_t len = 0;
        if (applies_to[i] &&
            experience_bounded_len(applies_to[i],
                                   ZCL_EXPERIENCE_REUSE_APPLIES_LEN_MAX,
                                   &len) &&
            experience_memory_overlaps(view, sizeof(*view),
                                       applies_to[i], len + 1u))
            return true;
    }
    return false;
}

static bool reuse_output_aliases(
    const char *workspace, const char *rule,
    const char *const *applies_to, size_t applies_count,
    const uint8_t expected_evaluator_signer[32],
    const struct zcl_experience_reuse_qualification_v1 *qualification,
    const struct zcl_experience_reuse_view_v1 *view)
{
    if ((qualification && experience_memory_overlaps(
             view, sizeof(*view), qualification, sizeof(*qualification))) ||
        (expected_evaluator_signer && experience_memory_overlaps(
             view, sizeof(*view), expected_evaluator_signer, 32u)))
        return true;
    size_t ws_bytes = 0, rule_len = 0;
    if (workspace && experience_workspace_size(workspace, &ws_bytes) &&
        experience_memory_overlaps(view, sizeof(*view), workspace, ws_bytes))
        return true;
    if (rule && experience_bounded_len(rule, ZCL_EXPERIENCE_REUSE_RULE_MAX,
                                       &rule_len) &&
        experience_memory_overlaps(view, sizeof(*view), rule, rule_len + 1u))
        return true;
    return reuse_applies_alias(applies_to, applies_count, view);
}

static bool reuse_check_parents_shape(
    const struct zcl_experience_reuse_qualification_v1 *q)
{
    if (q->parent_count > VCS_ZCODE_HEURISTIC_MAX_PARENTS)
        return false;
    for (size_t i = 0; i < VCS_ZCODE_HEURISTIC_MAX_PARENTS; i++) {
        bool active = i < q->parent_count;
        if (active != reuse_root_set(q->parent_roots[i])) return false;
        if (active && i > 0 &&
            memcmp(q->parent_roots[i - 1u], q->parent_roots[i], 32) >= 0)
            return false;
    }
    return true;
}

static bool reuse_check_snapshots_binding(
    const uint8_t expected_evaluator_signer[32],
    const struct zcl_experience_reuse_qualification_v1 *q)
{
    uint8_t action_root[32];
    return q->lifecycle_snapshot.schema_version ==
            VCS_ZCODE_HEURISTIC_LIFECYCLE_SNAPSHOT_VERSION &&
        q->replication_snapshot.schema_version ==
            VCS_ZCODE_HEURISTIC_REPLICATION_SNAPSHOT_VERSION &&
        q->replication_snapshot.statement_count != 0 &&
        experience_root_equal(q->lifecycle_snapshot.expected_signer,
                              expected_evaluator_signer) &&
        experience_root_equal(q->replication_snapshot.expected_evaluator_signer,
                              expected_evaluator_signer) &&
        experience_root_equal(q->lifecycle_snapshot.heuristic_root,
                              q->heuristic_root) &&
        experience_root_equal(q->replication_snapshot.heuristic_root,
                              q->heuristic_root) &&
        experience_root_equal(q->lifecycle_snapshot.anchor_statement_root,
                              q->result_root) &&
        experience_root_equal(q->replication_snapshot.anchor_statement_root,
                              q->result_root) &&
        vcs_build_action_v1_root_for_kind(
            VCS_BUILD_ACTION_KIND_BENCHMARK_V1, &q->benchmark_action,
            action_root);
}

static bool reuse_check_qualification_shape(
    const uint8_t expected_evaluator_signer[32],
    const struct zcl_experience_reuse_qualification_v1 *q)
{
    return reuse_root_set(expected_evaluator_signer) &&
        reuse_root_set(q->heuristic_root) &&
        reuse_root_set(q->bid_root) &&
        reuse_root_set(q->focus_root) &&
        reuse_root_set(q->result_root) &&
        reuse_check_parents_shape(q) &&
        reuse_check_snapshots_binding(expected_evaluator_signer, q);
}

static enum zcl_experience_reuse_status reuse_load_raw_exact(
    const char *workspace, const uint8_t root[32], size_t exact_bytes,
    uint8_t **wire_out)
{
    *wire_out = NULL;
    size_t wire_len = 0;
    int rc = vcs_object_load_raw_readonly_bounded(
        workspace, root, exact_bytes, wire_out, &wire_len);
    if (rc == -1) return ZCL_EXPERIENCE_REUSE_UNAVAILABLE;
    if (rc != 0 || wire_len != exact_bytes) {
        free(*wire_out);
        *wire_out = NULL;
        return ZCL_EXPERIENCE_REUSE_INELIGIBLE;
    }
    return ZCL_EXPERIENCE_REUSE_OK;
}

enum reuse_obj_kind {
    REUSE_OBJ_HEURISTIC = 0,
    REUSE_OBJ_BID,
    REUSE_OBJ_FOCUS,
    REUSE_OBJ_STATEMENT,
};

static size_t reuse_obj_wire_bytes(enum reuse_obj_kind kind)
{
    switch (kind) {
    case REUSE_OBJ_HEURISTIC: return VCS_ZCODE_HEURISTIC_WIRE_BYTES;
    case REUSE_OBJ_BID: return VCS_ZCODE_ATTENTION_BID_WIRE_BYTES;
    case REUSE_OBJ_FOCUS: return VCS_ZCODE_FOCUS_WIRE_BYTES;
    case REUSE_OBJ_STATEMENT: return VCS_ZCODE_SCIENCE_STATEMENT_WIRE_BYTES;
    }
    return 0;
}

static bool reuse_parse_and_reroot(
    enum reuse_obj_kind kind, const uint8_t *wire, size_t wire_len,
    const uint8_t expected_signer[32], void *out, uint8_t checked[32])
{
    switch (kind) {
    case REUSE_OBJ_HEURISTIC:
        return vcs_zcode_heuristic_parse(wire, wire_len, out) ==
                VCS_ZCODE_ATTENTION_OK &&
            vcs_zcode_heuristic_root(out, checked) == VCS_ZCODE_ATTENTION_OK;
    case REUSE_OBJ_BID:
        return vcs_zcode_attention_bid_parse(wire, wire_len, out) ==
                VCS_ZCODE_ATTENTION_OK &&
            vcs_zcode_attention_bid_root(out, checked) ==
                VCS_ZCODE_ATTENTION_OK;
    case REUSE_OBJ_FOCUS:
        return vcs_zcode_focus_parse(wire, wire_len, out) ==
                VCS_ZCODE_FOCUS_OK &&
            vcs_zcode_focus_root(out, checked) == VCS_ZCODE_FOCUS_OK;
    case REUSE_OBJ_STATEMENT:
        return vcs_zcode_science_statement_parse(wire, wire_len, out) ==
                VCS_ZCODE_SCIENCE_OK &&
            vcs_zcode_science_statement_root(out, checked) ==
                VCS_ZCODE_SCIENCE_OK &&
            vcs_zcode_science_statement_verify(out, expected_signer) ==
                VCS_ZCODE_SCIENCE_OK;
    }
    return false;
}

static enum zcl_experience_reuse_status reuse_load_object(
    const char *workspace, enum reuse_obj_kind kind,
    const uint8_t expected_root[32], const uint8_t expected_signer[32],
    void *out, size_t out_size)
{
    uint8_t *wire = NULL, checked[32];
    size_t wire_bytes = reuse_obj_wire_bytes(kind);
    enum zcl_experience_reuse_status st =
        reuse_load_raw_exact(workspace, expected_root, wire_bytes, &wire);
    if (st != ZCL_EXPERIENCE_REUSE_OK) return st;
    bool ok = reuse_parse_and_reroot(kind, wire, wire_bytes, expected_signer,
                                     out, checked) &&
              experience_root_equal(checked, expected_root);
    free(wire);
    if (!ok) memset(out, 0, out_size);
    return ok ? ZCL_EXPERIENCE_REUSE_OK : ZCL_EXPERIENCE_REUSE_INELIGIBLE;
}

struct reuse_loaded_objects {
    struct vcs_zcode_heuristic_v1 heuristic;
    struct vcs_zcode_heuristic_v1 parents[VCS_ZCODE_HEURISTIC_MAX_PARENTS];
    struct vcs_zcode_attention_bid_v1 bid;
    struct vcs_zcode_focus_v1 focus;
    struct vcs_zcode_science_statement_v1 statement;
};

static enum zcl_experience_reuse_status reuse_load_objects(
    const char *workspace, const uint8_t expected_evaluator_signer[32],
    const uint8_t expected_rule_root[32],
    const uint8_t expected_applicability_root[32],
    const struct zcl_experience_reuse_qualification_v1 *q,
    struct reuse_loaded_objects *objs)
{
    memset(objs, 0, sizeof(*objs));
    enum zcl_experience_reuse_status st = reuse_load_object(
        workspace, REUSE_OBJ_HEURISTIC, q->heuristic_root, NULL,
        &objs->heuristic, sizeof(objs->heuristic));
    if (st != ZCL_EXPERIENCE_REUSE_OK) return st;
    if (objs->heuristic.parent_count != q->parent_count ||
        !experience_root_equal(objs->heuristic.proposed_rule_root,
                               expected_rule_root) ||
        !experience_root_equal(objs->heuristic.applicability_root,
                               expected_applicability_root))
        return ZCL_EXPERIENCE_REUSE_INELIGIBLE;
    for (size_t i = 0; i < q->parent_count; i++) {
        if (!experience_root_equal(objs->heuristic.parent_roots[i],
                                   q->parent_roots[i]))
            return ZCL_EXPERIENCE_REUSE_INELIGIBLE;
        st = reuse_load_object(workspace, REUSE_OBJ_HEURISTIC,
                               q->parent_roots[i], NULL, &objs->parents[i],
                               sizeof(objs->parents[i]));
        if (st != ZCL_EXPERIENCE_REUSE_OK) return st;
    }
    st = reuse_load_object(workspace, REUSE_OBJ_BID, q->bid_root, NULL,
                           &objs->bid, sizeof(objs->bid));
    if (st != ZCL_EXPERIENCE_REUSE_OK) return st;
    st = reuse_load_object(workspace, REUSE_OBJ_FOCUS, q->focus_root, NULL,
                           &objs->focus, sizeof(objs->focus));
    if (st != ZCL_EXPERIENCE_REUSE_OK) return st;
    st = reuse_load_object(workspace, REUSE_OBJ_STATEMENT, q->result_root,
                           expected_evaluator_signer, &objs->statement,
                           sizeof(objs->statement));
    if (st != ZCL_EXPERIENCE_REUSE_OK) return st;
    if (!experience_root_equal(objs->bid.evidence_root,
                               objs->statement.provenance_root))
        return ZCL_EXPERIENCE_REUSE_INELIGIBLE;
    return ZCL_EXPERIENCE_REUSE_OK;
}

static bool reuse_qualified_selected(
    const struct vcs_zcode_attention_qualified_report *qualified,
    size_t selected)
{
    return selected == 0u &&
        qualified->verified_count == 1u &&
        qualified->retained_count == 1u &&
        qualified->qualified_count == 1u &&
        qualified->retained_unqualified_count == 0u &&
        qualified->retired_count == 0u &&
        qualified->choice.frontier.input_count == 1u &&
        qualified->choice.frontier.frontier_count == 1u &&
        qualified->choice.frontier.returned_count == 1u;
}

static bool reuse_check_inputs(
    const char *rule, const char *const *applies_to, size_t applies_count,
    const uint8_t expected_evaluator_signer[32],
    const struct zcl_experience_reuse_qualification_v1 *qualification,
    int64_t now_unix, uint8_t expected_rule_root[32],
    uint8_t expected_applicability_root[32])
{
    size_t rule_len = 0;
    return rule && expected_evaluator_signer && qualification &&
        now_unix > 0 &&
        experience_bounded_len(rule, ZCL_EXPERIENCE_REUSE_RULE_MAX,
                               &rule_len) &&
        zcl_experience_rule_root(rule, rule_len, expected_rule_root) &&
        zcl_experience_applicability_root(applies_to, applies_count,
                                          expected_applicability_root) &&
        reuse_check_qualification_shape(expected_evaluator_signer,
                                        qualification);
}

enum zcl_experience_reuse_status zcl_experience_reuse_read(
    const char *workspace, const char *rule,
    const char *const *applies_to, size_t applies_count,
    const uint8_t expected_evaluator_signer[32],
    const struct zcl_experience_reuse_qualification_v1 *qualification,
    int64_t now_unix, struct zcl_experience_reuse_view_v1 *view)
{
    if (!view) return ZCL_EXPERIENCE_REUSE_INELIGIBLE;
    if (reuse_output_aliases(workspace, rule, applies_to, applies_count,
                             expected_evaluator_signer, qualification, view))
        return ZCL_EXPERIENCE_REUSE_INELIGIBLE;
    memset(view, 0, sizeof(*view));

    size_t ws_bytes = 0;
    if (!experience_workspace_size(workspace, &ws_bytes))
        return ZCL_EXPERIENCE_REUSE_UNAVAILABLE;

    uint8_t expected_rule_root[32], expected_applicability_root[32];
    if (!reuse_check_inputs(rule, applies_to, applies_count,
                            expected_evaluator_signer, qualification, now_unix,
                            expected_rule_root, expected_applicability_root))
        return ZCL_EXPERIENCE_REUSE_INELIGIBLE;

    struct reuse_loaded_objects objs;
    enum zcl_experience_reuse_status st = reuse_load_objects(
        workspace, expected_evaluator_signer, expected_rule_root,
        expected_applicability_root, qualification, &objs);
    if (st != ZCL_EXPERIENCE_REUSE_OK) return st;

    size_t selected = SIZE_MAX;
    struct vcs_zcode_attention_qualified_report qualified = {0};
    enum vcs_zcode_attention_error err =
        vcs_zcode_attention_frontier_next_verified_with_lifecycle_and_replication(
            workspace, &objs.bid, 1u, &objs.heuristic,
            qualification->parent_count ? objs.parents : NULL,
            qualification->parent_count, &objs.statement,
            &qualification->lifecycle_snapshot,
            &qualification->benchmark_action,
            &qualification->replication_snapshot, &objs.focus,
            objs.bid.priority_policy_root,
            qualification->lifecycle_snapshot.local_policy_root,
            qualification->replication_snapshot.local_policy_root,
            objs.bid.bid_evaluator_root, expected_evaluator_signer, now_unix,
            &selected, 1u, &qualified);
    if (err == VCS_ZCODE_ATTENTION_CAS)
        return ZCL_EXPERIENCE_REUSE_UNAVAILABLE;
    if (err != VCS_ZCODE_ATTENTION_OK ||
        !reuse_qualified_selected(&qualified, selected))
        return ZCL_EXPERIENCE_REUSE_INELIGIBLE;

    memcpy(view->applicability_root, objs.heuristic.applicability_root, 32);
    memcpy(view->supporting_evidence_root, objs.bid.evidence_root, 32);
    memcpy(view->lifecycle_status, "RETAINED", sizeof("RETAINED"));
    memcpy(view->support_relation, "SUPPORT", sizeof("SUPPORT"));
    memcpy(view->invalidation_status, "not_invalidated",
           sizeof("not_invalidated"));
    return ZCL_EXPERIENCE_REUSE_OK;
}

/* ── Read-only collective learning pilot measurement (P5) ────────────── */

static enum zcl_experience_compilation_error pilot_map_forecast_error(
    enum vcs_zcode_forecast_error err)
{
    switch (err) {
    case VCS_ZCODE_FORECAST_OK: return ZCL_EXPERIENCE_COMPILATION_OK;
    case VCS_ZCODE_FORECAST_NULL: return ZCL_EXPERIENCE_COMPILATION_NULL;
    case VCS_ZCODE_FORECAST_ALIAS: return ZCL_EXPERIENCE_COMPILATION_ALIAS;
    case VCS_ZCODE_FORECAST_OVERFLOW:
        return ZCL_EXPERIENCE_COMPILATION_OVERFLOW;
    default: return ZCL_EXPERIENCE_COMPILATION_PILOT;
    }
}

static bool pilot_episode_aliases(
    const struct zcl_experience_episode_v1 *ep, const void *out,
    size_t out_size)
{
    if (!ep) return false;
    size_t ws_bytes = 0;
    if (ep->workspace) (void)experience_workspace_size(ep->workspace, &ws_bytes);
    return experience_output_aliases(ep, out, out_size, ws_bytes);
}

static bool pilot_question_aliases(
    const struct zcl_experience_pilot_question_v1 *q,
    const struct vcs_zcode_forecast_pilot_report_v1 *out)
{
    if (pilot_episode_aliases(q->episode, out, sizeof(*out)) ||
        pilot_episode_aliases(q->retrieval_episode, out, sizeof(*out)))
        return true;
    size_t h_bytes = 0;
    if (q->history && q->history_count > 0 &&
        (!zcl_size_mul(q->history_count, sizeof(*q->history), &h_bytes) ||
         experience_memory_overlaps(out, sizeof(*out), q->history, h_bytes)))
        return true;
    for (size_t a = 0; a < VCS_ZCODE_FORECAST_PILOT_ARM_COUNT; a++) {
        const struct zcl_experience_pilot_arm_v1 *arm = &q->arms[a];
        size_t f_bytes = 0;
        if (arm->forecasts && arm->forecast_count > 0 &&
            (!zcl_size_mul(arm->forecast_count, sizeof(*arm->forecasts),
                           &f_bytes) ||
             experience_memory_overlaps(out, sizeof(*out),
                                        arm->forecasts, f_bytes)))
            return true;
        if (arm->usage.binding &&
            experience_memory_overlaps(out, sizeof(*out), arm->usage.binding,
                                       sizeof(*arm->usage.binding)))
            return true;
    }
    return false;
}

static bool pilot_service_aliases_out(
    const struct zcl_experience_pilot_v1 *pilot,
    const struct vcs_zcode_forecast_pilot_report_v1 *out)
{
    if (experience_memory_overlaps(out, sizeof(*out), pilot, sizeof(*pilot)))
        return true;
    if (!pilot->questions) return false;
    if (pilot->question_count == 0)
        return experience_memory_overlaps(out, sizeof(*out), pilot->questions,
                                          sizeof(*pilot->questions));
    size_t q_bytes = 0;
    if (!zcl_size_mul(pilot->question_count, sizeof(*pilot->questions),
                      &q_bytes) ||
        experience_memory_overlaps(out, sizeof(*out),
                                   pilot->questions, q_bytes))
        return true;
    if (pilot->question_count > VCS_ZCODE_FORECAST_PILOT_MAX_QUESTIONS)
        return false;
    for (size_t i = 0; i < pilot->question_count; i++) {
        if (pilot_question_aliases(&pilot->questions[i], out)) return true;
    }
    return false;
}

static void pilot_normalize_arm(
    const struct zcl_experience_pilot_arm_v1 *src, size_t arm_idx,
    const uint8_t task_root[32], bool lesson_relevant,
    int64_t evidence_receipt_unix,
    const struct vcs_zcode_specialist_report_v1 *report,
    struct vcs_zcode_forecast_pilot_arm_input_v1 *dst)
{
    memset(dst, 0, sizeof(*dst));
    dst->present = src->present;
    dst->verified_reuse = src->verified_reuse;
    dst->forecasts = src->forecasts;
    dst->forecast_count = src->forecast_count;
    dst->usage = src->usage;
    if (arm_idx == VCS_ZCODE_FORECAST_PILOT_ARM_RETRIEVAL) {
        dst->lesson_relevant = lesson_relevant;
        dst->evidence_receipt_unix = evidence_receipt_unix;
        dst->usage.has_recomputation = true;
        dst->usage.proof_reuse_count = report->proof_reuse_count;
        dst->usage.duplicate_actions = report->duplicate_actions;
    }
    if (dst->usage.binding &&
        (!experience_root_equal(dst->usage.binding->task_root, task_root) ||
         dst->usage.binding->attempt_id == 0 ||
         !zcl_bytes_any_set(dst->usage.binding->fleet_cost_receipt_root, 32)))
        dst->usage.binding_ambiguous = true;
}

static enum zcl_experience_compilation_error pilot_prepare_question(
    const struct zcl_experience_pilot_v1 *pilot,
    const struct zcl_experience_pilot_question_v1 *q,
    struct vcs_zcode_forecast_pilot_question_v1 *norm)
{
    if (!q->episode)
        return experience_fail(ZCL_EXPERIENCE_COMPILATION_NULL,
                               "pilot question episode absent");
    struct zcl_experience_compilation_v1 compiled;
    enum zcl_experience_compilation_error err =
        experience_evaluate_checked(q->episode, false, &compiled);
    if (err != ZCL_EXPERIENCE_COMPILATION_OK) return err;
    if (!experience_root_equal(q->episode->heuristic->preregistration_root,
                               pilot->preregistration_root))
        return experience_fail(ZCL_EXPERIENCE_COMPILATION_PILOT,
                               "episode preregistration root moved");
    bool lesson_relevant = compiled.lesson_relevant;
    int64_t evidence_receipt_unix = q->episode->work_receipt->finished_unix;
    if (q->retrieval_episode) {
        struct zcl_experience_compilation_v1 ret_compiled;
        err = experience_evaluate_checked(
            q->retrieval_episode, false, &ret_compiled);
        if (err != ZCL_EXPERIENCE_COMPILATION_OK) return err;
        lesson_relevant = ret_compiled.lesson_relevant;
        evidence_receipt_unix =
            q->retrieval_episode->work_receipt->finished_unix;
    }
    uint8_t task_root[32];
    if (vcs_zcode_task_root(q->episode->task, task_root) != VCS_ZCODE_DEV_OK)
        return experience_fail(ZCL_EXPERIENCE_COMPILATION_RECEIPT,
                               "pilot episode task root failed");

    memset(norm, 0, sizeof(*norm));
    memcpy(norm->preregistration_root,
           q->episode->heuristic->preregistration_root, 32);
    memcpy(norm->subject_root, q->subject_root, 32);
    memcpy(norm->resolved_basis_root, q->resolved_basis_root, 32);
    memcpy(norm->focus_root, compiled.focus_root, 32);
    memcpy(norm->story_graph_root, compiled.story_root, 32);
    memcpy(norm->attention_bid_root, compiled.bid_root, 32);
    memcpy(norm->receipt_root, compiled.receipt_root, 32);
    norm->event_start_unix = q->event_start_unix;
    norm->h0_cutoff_unix = q->h0_cutoff_unix;
    norm->outcome = q->outcome;
    norm->history = q->history;
    norm->history_count = q->history_count;
    norm->history_capped = q->history_capped;
    norm->history_omitted_rows = q->history_omitted_rows;
    for (size_t a = 0; a < VCS_ZCODE_FORECAST_PILOT_ARM_COUNT; a++) {
        pilot_normalize_arm(&q->arms[a], a, task_root, lesson_relevant,
                            evidence_receipt_unix,
                            q->episode->specialist_report, &norm->arms[a]);
    }
    return ZCL_EXPERIENCE_COMPILATION_OK;
}

enum zcl_experience_compilation_error zcl_experience_pilot_measure(
    const struct zcl_experience_pilot_v1 *pilot,
    struct vcs_zcode_forecast_pilot_report_v1 *out)
{
    if (!out)
        return experience_fail(ZCL_EXPERIENCE_COMPILATION_NULL,
                               "pilot output absent");
    if (!pilot) {
        memset(out, 0, sizeof(*out));
        return experience_fail(ZCL_EXPERIENCE_COMPILATION_NULL,
                               "pilot input absent");
    }
    if (pilot_service_aliases_out(pilot, out))
        return experience_fail(ZCL_EXPERIENCE_COMPILATION_ALIAS,
                               "pilot output overlaps input");
    memset(out, 0, sizeof(*out));
    if (!pilot->questions)
        return experience_fail(ZCL_EXPERIENCE_COMPILATION_NULL,
                               "pilot questions absent");
    if (pilot->question_count == 0 ||
        pilot->question_count > VCS_ZCODE_FORECAST_PILOT_MAX_QUESTIONS)
        return experience_fail(ZCL_EXPERIENCE_COMPILATION_PILOT,
                               "pilot question count out of bounds");
    if (!zcl_bytes_any_set(pilot->preregistration_root, 32))
        return experience_fail(ZCL_EXPERIENCE_COMPILATION_PILOT,
                               "pilot preregistration root zero");

    struct vcs_zcode_forecast_pilot_question_v1
        normalized[VCS_ZCODE_FORECAST_PILOT_MAX_QUESTIONS];
    for (size_t i = 0; i < pilot->question_count; i++) {
        enum zcl_experience_compilation_error err =
            pilot_prepare_question(pilot, &pilot->questions[i], &normalized[i]);
        if (err != ZCL_EXPERIENCE_COMPILATION_OK) return err;
    }

    struct vcs_zcode_forecast_pilot_input_v1 fold_in = {
        .questions = normalized,
        .question_count = pilot->question_count,
        .h0_window_n = pilot->h0_window_n,
        .h0_min_samples = pilot->h0_min_samples,
    };
    memcpy(fold_in.preregistration_root, pilot->preregistration_root, 32);
    enum vcs_zcode_forecast_error ferr =
        vcs_zcode_forecast_pilot_measure(&fold_in, out);
    if (ferr != VCS_ZCODE_FORECAST_OK) {
        memset(out, 0, sizeof(*out));
        return experience_fail(pilot_map_forecast_error(ferr),
                               vcs_zcode_forecast_error_string(ferr));
    }
    return ZCL_EXPERIENCE_COMPILATION_OK;
}
