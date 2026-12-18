/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Idempotent READY_FOR_ACCEPTANCE -> non-author review request bridge
 *          over existing build_jobs/build_actions/build_proof_events/CAS
 *          authorities, retaining human acceptance and publication policy. */

#include "services/build_fabric_async.h"

#include "base/bytes.h"
#include "base/hex.h"
#include "crypto/sha3.h"
#include "models/build_fabric.h"
#include "services/build_fabric_service.h"
#include "util/log_macros.h"
#include "vcs/build_action.h"
#include "vcs/vcs_object.h"
#include "vcs/zcode_dev.h"

#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static bool bfr_hex64_valid(const char *s)
{
    uint8_t tmp[32];
    bool decoded = s != NULL && zcl_hex_decode_lower(s, tmp, sizeof(tmp));
    return decoded;
}

static bool bfr_hex64_eq(const char *a, const char *b)
{
    return bfr_hex64_valid(a) && b && strcmp(a, b) == 0;
}

static bool bfr_load_cas_candidate(
    const char *workspace, const char *candidate_root_hex,
    struct vcs_zcode_candidate_v1 *candidate)
{
    uint8_t want[32], got[32];
    uint8_t *wire = NULL;
    size_t wire_len = 0u;
    if (!workspace || workspace[0] != '/' ||
        !zcl_hex_decode_lower(candidate_root_hex, want, 32u)) {
        LOG_WARN("build_fabric", "Cannot prepare this build for review. Check that the "
                 "workspace is an absolute path and the candidate ID is 64 lowercase hexadecimal characters.");
        return false;
    }
    bool ok = vcs_object_load_raw_readonly_bounded(
                  workspace, want, VCS_ZCODE_CANDIDATE_WIRE_BYTES,
                  &wire, &wire_len) == 0 &&
              vcs_zcode_candidate_parse(wire, wire_len, candidate) ==
                  VCS_ZCODE_DEV_OK &&
              vcs_zcode_candidate_root(candidate, got) == VCS_ZCODE_DEV_OK &&
              memcmp(got, want, 32u) == 0 &&
              zcl_bytes_any_set(candidate->author_pubkey, 32u);
    free(wire);
    return ok;
}

static bool bfr_load_cas_task_candidate_policy(
    const char *workspace, const struct db_build_action *base_action,
    int64_t now, struct vcs_zcode_task_v1 *task,
    struct vcs_zcode_candidate_v1 *candidate,
    struct vcs_zcode_proof_policy_v1 *policy)
{
    uint8_t want_task[32], want_pol[32], got[32];
    uint8_t *wire = NULL;
    size_t wire_len = 0u;
    if (!zcl_hex_decode_lower(base_action->task_root_sha3, want_task, 32u) ||
        !zcl_hex_decode_lower(base_action->proof_policy_root_sha3, want_pol, 32u)) {
        LOG_WARN("build_fabric", "review bridge: malformed task or policy root");
        return false;
    }

    bool ok = vcs_object_load_raw_readonly_bounded(
                  workspace, want_task, VCS_ZCODE_TASK_WIRE_BYTES,
                  &wire, &wire_len) == 0 &&
              vcs_zcode_task_parse(wire, wire_len, task) == VCS_ZCODE_DEV_OK &&
              vcs_zcode_task_root(task, got) == VCS_ZCODE_DEV_OK &&
              memcmp(got, want_task, 32u) == 0 &&
              memcmp(task->proof_policy_root, want_pol, 32u) == 0;
    free(wire); wire = NULL; wire_len = 0u;
    if (!ok) {
        LOG_WARN("build_fabric", "review bridge: CAS task verification failed");
        return false;
    }

    ok = vcs_object_load_raw_readonly_bounded(
             workspace, want_pol, VCS_ZCODE_PROOF_POLICY_WIRE_BYTES,
             &wire, &wire_len) == 0 &&
         vcs_zcode_proof_policy_parse(wire, wire_len, policy) ==
             VCS_ZCODE_DEV_OK &&
         vcs_zcode_proof_policy_root(policy, got) == VCS_ZCODE_DEV_OK &&
         memcmp(got, want_pol, 32u) == 0;
    free(wire);
    if (!ok) {
        LOG_WARN("build_fabric", "review bridge: CAS policy verification failed");
        return false;
    }

    return bfr_load_cas_candidate(workspace, base_action->candidate_root_sha3,
                                  candidate) &&
           vcs_zcode_candidate_validate_for_task(task, candidate, now) ==
               VCS_ZCODE_DEV_OK;
}

static bool bfr_action_row_competes(
    struct node_db *ndb, const char *task_root_sha3,
    const char *our_candidate_root_sha3, const char *other_candidate_root_sha3)
{
    struct db_build_proof_event evs[64];
    int n = db_build_proof_events_for_task(ndb, task_root_sha3, evs, 64u);
    if (n <= 0 || n >= 64)
        return true; /* fail closed */
    bool other_all_superseded = true;
    bool other_seen_in_events = false;
    for (int i = 0; i < n; i++) {
        if (strcmp(evs[i].candidate_root_sha3, other_candidate_root_sha3) != 0)
            continue;
        other_seen_in_events = true;
        if (strcmp(evs[i].state, "SUPERSEDED") != 0)
            other_all_superseded = false;
    }
    (void)our_candidate_root_sha3;
    return !other_seen_in_events || !other_all_superseded;
}

static struct zcl_result bfr_check_no_competing_candidates(
    struct node_db *ndb, const struct db_build_proof_event *ready_event,
    const struct db_build_action *base_action)
{
    struct db_build_proof_event sibling[64];
    int n = db_build_proof_events_for_task(ndb, base_action->task_root_sha3,
                                           sibling, 64u);
    if (n <= 0 || n >= 64)
        return ZCL_ERR(-1, "cannot inspect task proof events for staleness");
    bool saw_ready = false;
    for (int i = 0; i < n; i++) {
        if (strcmp(sibling[i].action_id, ready_event->action_id) == 0)
            saw_ready = true;
        if (strcmp(sibling[i].state, "SUPERSEDED") == 0)
            continue;
        if (strcmp(sibling[i].candidate_root_sha3,
                   base_action->candidate_root_sha3) != 0)
            return ZCL_ERR(-1, "task has a newer or competing active candidate");
    }
    if (!saw_ready)
        return ZCL_ERR(-1, "task proof event scan did not observe ready action");

    char cursor[BUILD_FABRIC_ID_HEX + 1] = "";
    for (unsigned step = 0u; step < 64u; step++) {
        int found = db_build_task_candidate_next(
            ndb, base_action->task_root_sha3, cursor, cursor);
        if (found < 0)
            return ZCL_ERR(-1, "cannot scan task candidates for staleness");
        if (found == 0)
            return ZCL_OK;
        if (strcmp(cursor, base_action->candidate_root_sha3) != 0 &&
            bfr_action_row_competes(ndb, base_action->task_root_sha3,
                                    base_action->candidate_root_sha3, cursor))
            return ZCL_ERR(-1, "task has a competing candidate action");
    }
    return ZCL_ERR(-1, "task candidate scan exceeded safety bound");
}

static struct zcl_result bfr_check_fresh_source_and_task(
    struct node_db *ndb, const struct db_build_proof_event *ready_event,
    const struct db_build_job *base_job,
    const struct db_build_action *base_action,
    const struct vcs_zcode_task_v1 *task,
    const struct vcs_zcode_candidate_v1 *candidate,
    const char *expected_base_source_root_sha3)
{
    char cand_source_hex[BUILD_FABRIC_ID_HEX + 1];
    char task_source_hex[BUILD_FABRIC_ID_HEX + 1];
    zcl_hex_encode(candidate->candidate_source_root, 32u, cand_source_hex);
    zcl_hex_encode(task->source_root, 32u, task_source_hex);

    if (!bfr_hex64_eq(ready_event->source_root_sha3, base_job->source_cas_sha3) ||
        !bfr_hex64_eq(base_job->source_cas_sha3, cand_source_hex))
        return ZCL_ERR(-1, "ready event source does not match candidate source root");
    if (expected_base_source_root_sha3 &&
        !bfr_hex64_eq(expected_base_source_root_sha3, task_source_hex))
        return ZCL_ERR(-1, "stale base source root for review request");
    return bfr_check_no_competing_candidates(ndb, ready_event, base_action);
}

static struct zcl_result bfr_build_review_plan(
    const struct db_build_action *base, const struct db_build_job *base_job,
    int64_t now, struct db_build_job *review_job,
    struct db_build_action *review_action)
{
    if (base->sequence < 0 || base->sequence >= INT64_MAX)
        return ZCL_ERR(-1, "base action sequence overflow");
    memset(review_action, 0, sizeof(*review_action));
    review_action->sequence = base->sequence + 1;
    (void)snprintf(review_action->kind, sizeof(review_action->kind), "%s",
                   VCS_BUILD_ACTION_KIND_REVIEW_V1);
    (void)snprintf(review_action->state, sizeof(review_action->state),
                   "SNAPSHOTTED");
    (void)snprintf(review_action->input_root_sha3,
                   sizeof(review_action->input_root_sha3), "%s",
                   base->candidate_root_sha3);
    (void)snprintf(review_action->task_root_sha3,
                   sizeof(review_action->task_root_sha3), "%s",
                   base->task_root_sha3);
    (void)snprintf(review_action->candidate_root_sha3,
                   sizeof(review_action->candidate_root_sha3), "%s",
                   base->candidate_root_sha3);
    (void)snprintf(review_action->proof_policy_root_sha3,
                   sizeof(review_action->proof_policy_root_sha3), "%s",
                   base->proof_policy_root_sha3);
    (void)snprintf(review_action->target, sizeof(review_action->target), "%s",
                   VCS_BUILD_TARGET_V1);

    uint8_t flags[32], env[32];
    if (!vcs_build_action_v1_fixed_flags_root_for_kind(
            review_action->kind, flags) ||
        !vcs_build_action_v1_fixed_environment_root_for_kind(
            review_action->kind, env))
        return ZCL_ERR(-1, "review action fixed roots unavailable");
    zcl_hex_encode(flags, 32u, review_action->flags_sha3);
    zcl_hex_encode(env, 32u, review_action->environment_sha3);
    (void)snprintf(review_action->virtual_workdir,
                   sizeof(review_action->virtual_workdir), "%s",
                   VCS_BUILD_REVIEW_VIRTUAL_ROOT_V1);
    (void)snprintf(review_action->declared_outputs,
                   sizeof(review_action->declared_outputs), "%s",
                   VCS_BUILD_REVIEW_OUTPUT_V1);
    (void)snprintf(review_action->resource_policy,
                   sizeof(review_action->resource_policy), "%s",
                   VCS_BUILD_REVIEW_RESOURCE_POLICY_V1);
    review_action->created_at = review_action->updated_at = now;

    *review_job = *base_job;
    review_job->job_id[0] = '\0';
    (void)snprintf(review_job->state, sizeof(review_job->state), "PLANNED");
    review_job->outcome[0] = '\0';
    review_job->cancel_requested = 0;
    review_job->created_at = review_job->updated_at = now;

    ZCL_CHECK(build_fabric_action_id(review_job, review_action,
                                     review_action->action_id));
    ZCL_CHECK(build_fabric_job_id(review_job, review_action->action_id,
                                  review_job->job_id));
    (void)snprintf(review_action->job_id, sizeof(review_action->job_id), "%s",
                   review_job->job_id);
    return ZCL_OK;
}

static struct zcl_result bfr_load_ready_base(
    struct node_db *ndb, const char *action_id,
    struct db_build_proof_event *ready_event,
    struct db_build_action *base_action, struct db_build_job *base_job)
{
    if (!db_build_proof_event_latest(ndb, action_id, ready_event))
        return ZCL_ERR(-1, "no proof event found for base action");
    if (strcmp(ready_event->state, "READY_FOR_ACCEPTANCE") != 0 &&
        strcmp(ready_event->state, "RECEIPT_VERIFIED") != 0)
        return ZCL_ERR(-1, "base action state %s is not eligible for review",
                       ready_event->state);
    if (!ready_event->workspace[0] || ready_event->workspace[0] != '/' ||
        !db_build_action_find(ndb, action_id, base_action) ||
        !db_build_job_find(ndb, base_action->job_id, base_job))
        return ZCL_ERR(-1, "ready action or job row is missing");
    if (strcmp(base_action->kind, VCS_BUILD_ACTION_KIND_REVIEW_V1) == 0)
        return ZCL_ERR(-1, "cannot chain a review request from a review action");
    if (!bfr_hex64_eq(ready_event->task_root_sha3, base_action->task_root_sha3) ||
        !bfr_hex64_eq(ready_event->candidate_root_sha3,
                      base_action->candidate_root_sha3) ||
        !bfr_hex64_eq(ready_event->proof_policy_root_sha3,
                      base_action->proof_policy_root_sha3))
        return ZCL_ERR(-1, "ready event roots disagree with base action");
    return ZCL_OK;
}

static bool bfr_job_needs_submit(const char *state)
{
    return strcmp(state, "PLANNED") == 0 ||
           strcmp(state, "SNAPSHOTTED") == 0 ||
           strcmp(state, "QUEUED") == 0;
}

static bool bfr_job_inactive(const char *state)
{
    return strcmp(state, "CANCELLED") == 0 || strcmp(state, "FAILED") == 0 ||
           strcmp(state, "DISPUTED") == 0;
}

/* The evaluator has already checked the signed receipt facts and authority. */
static bool bfr_non_review_set(const char *workspace, const char *root_hex)
{
    uint8_t root[32], checked[32], *wire = NULL;
    uint8_t members[VCS_ZCODE_PROOF_SET_MAX_RECEIPTS][32];
    size_t len = 0, count = 0;
    bool ok = zcl_hex_decode_lower(root_hex, root, 32) &&
        vcs_object_load_raw_bounded(workspace, root,
            VCS_ZCODE_PROOF_SET_WIRE_MAX, &wire, &len) == 0 &&
        vcs_zcode_proof_set_parse(wire, len, members,
            VCS_ZCODE_PROOF_SET_MAX_RECEIPTS, &count) == VCS_ZCODE_DEV_OK &&
        vcs_zcode_proof_set_root((const uint8_t (*)[32])members, count, checked)
            == VCS_ZCODE_DEV_OK && memcmp(root, checked, 32) == 0;
    free(wire);
    for (size_t i = 0; ok && i < count; i++) {
        struct vcs_zcode_work_receipt_v1 receipt;
        wire = NULL; len = 0;
        ok = vcs_object_load_raw_bounded(workspace, members[i],
                VCS_ZCODE_WORK_RECEIPT_WIRE_BYTES, &wire, &len) == 0 &&
            vcs_zcode_work_receipt_parse(wire, len, &receipt) == VCS_ZCODE_DEV_OK &&
            vcs_zcode_work_receipt_id(&receipt, checked) == VCS_ZCODE_DEV_OK &&
            memcmp(members[i], checked, 32) == 0 &&
            receipt.work_kind != VCS_ZCODE_WORK_REVIEW;
        free(wire);
    }
    return ok;
}

static struct zcl_result bfr_review_binding(
    struct node_db *ndb, const struct db_build_proof_event *event,
    const struct db_build_action *base,
    const struct vcs_zcode_proof_policy_v1 *policy, int64_t now, char out[65])
{
    struct build_fabric_proof_evaluation eval = {0};
    ZCL_CHECK(build_fabric_proof_materialize(
        ndb, event->workspace, base->action_id, now, &eval));
    if (!eval.non_review_satisfied)
        return ZCL_ERR(-1, "review requires current non-review proof satisfaction");
    if (strcmp(event->state, "RECEIPT_VERIFIED") == 0 &&
        (!(policy->required_proofs & VCS_ZCODE_PROOF_REVIEW) ||
         eval.review_satisfied ||
         eval.policy_satisfied))
        return ZCL_ERR(-1, "review requires all non-review proofs and an unmet review");
    if (!eval.proof_set_root_sha3[0] ||
        !bfr_non_review_set(event->workspace, eval.proof_set_root_sha3))
        return ZCL_ERR(-1, "review requires verified non-review proof set");
    uint8_t wire[72], root[32];
    memcpy(wire, "ZCRBND1\n", 8);
    if (!zcl_hex_decode_lower(base->action_id, wire + 8, 32) ||
        !zcl_hex_decode_lower(eval.proof_set_root_sha3, wire + 40, 32))
        return ZCL_ERR(-1, "review binding roots are invalid");
    sha3_256(wire, sizeof(wire), root);
    if (!vcs_object_put_addressed(event->workspace, root, wire, sizeof(wire)))
        return ZCL_ERR(-1, "review binding CAS write failed");
    zcl_hex_encode(root, 32, out);
    return ZCL_OK;
}

static struct zcl_result bfr_ensure_review_persisted(
    struct node_db *ndb, const struct db_build_proof_event *ready_event,
    const struct db_build_job *review_job,
    const struct db_build_action *review_action, const char *binding,
    int64_t now, struct db_build_proof_event *review_event, bool *created)
{
    uint64_t req_id = build_fabric_proof_request_id(review_action->action_id);
    if (req_id == 0u)
        return ZCL_ERR(-1, "review request id derivation failed");
    *created = false;
    if (db_build_proof_event_requested(ndb, review_action->action_id, req_id,
                                       review_event)) {
        if (strcmp(review_event->context_root_sha3, binding) != 0)
            return ZCL_ERR(-1, "review request binding is absent or differs");
        struct db_build_proof_event latest_review;
        struct db_build_action existing_action;
        struct db_build_job existing_job;
        if (!db_build_action_find(ndb, review_action->action_id,
                                  &existing_action) ||
            !db_build_job_find(ndb, review_job->job_id, &existing_job) ||
            !db_build_proof_event_latest(ndb, review_action->action_id,
                                         &latest_review) ||
            strcmp(latest_review.state, "SUPERSEDED") == 0 ||
            bfr_job_inactive(existing_job.state))
            return ZCL_ERR(-1, "existing review request is missing or inactive");
        return ZCL_OK;
    }

    ZCL_CHECK(build_fabric_plan(ndb, review_job, review_action));
    struct db_build_job current_job;
    if (!db_build_job_find(ndb, review_job->job_id, &current_job) ||
        bfr_job_inactive(current_job.state))
        return ZCL_ERR(-1, "review job is missing or inactive");
    if (bfr_job_needs_submit(current_job.state))
        ZCL_CHECK(build_fabric_submit(ndb, review_job->job_id, now));
    return build_fabric_proof_request_review_bound(
        ndb, review_action->action_id, ready_event->workspace, binding, now,
        review_event, created);
}

static void bfr_fill_result(
    const char *base_action_id, const struct db_build_action *review_action,
    const struct db_build_proof_event *review_event,
    const struct vcs_zcode_candidate_v1 *candidate, bool created,
    struct build_fabric_review_request *out)
{
    (void)snprintf(out->base_action_id, sizeof(out->base_action_id), "%s",
                   base_action_id);
    (void)snprintf(out->review_action_id, sizeof(out->review_action_id), "%s",
                   review_action->action_id);
    (void)snprintf(out->review_job_id, sizeof(out->review_job_id), "%s",
                   review_action->job_id);
    (void)snprintf(out->review_event_root, sizeof(out->review_event_root), "%s",
                   review_event->event_root);
    (void)snprintf(out->task_root_sha3, sizeof(out->task_root_sha3), "%s",
                   review_action->task_root_sha3);
    (void)snprintf(out->candidate_root_sha3, sizeof(out->candidate_root_sha3),
                   "%s", review_action->candidate_root_sha3);
    (void)snprintf(out->source_root_sha3, sizeof(out->source_root_sha3), "%s",
                   review_event->source_root_sha3);
    (void)snprintf(out->proof_policy_root_sha3,
                   sizeof(out->proof_policy_root_sha3), "%s",
                   review_action->proof_policy_root_sha3);
    zcl_hex_encode(candidate->author_pubkey, 32u, out->excluded_author_pubkey);
    out->review_request_id = review_event->request_id;
    out->created = created;
    out->human_publication_retained = true;
}

struct zcl_result build_fabric_review_worker_eligible(
    struct node_db *ndb, const struct db_build_action *action,
    const char *worker_signer_pubkey)
{
    if (!ndb || !ndb->open || !action)
        return ZCL_ERR(-1, "review claim guard requires open db and action");
    if (strcmp(action->kind, VCS_BUILD_ACTION_KIND_REVIEW_V1) != 0)
        return ZCL_OK;
    if (!action->candidate_root_sha3[0])
        return ZCL_OK; /* non-ZCODE-bound synthetic action has no author */
    if (!bfr_hex64_valid(worker_signer_pubkey))
        return ZCL_ERR(-1, "review claim guard: invalid worker signer pubkey");
    char workspace[4096] = "";
    if (!db_build_proof_event_workspace_for_candidate(
            ndb, action->action_id, action->task_root_sha3,
            action->candidate_root_sha3, workspace))
        return ZCL_ERR(-1, "review claim guard: missing candidate workspace");
    struct vcs_zcode_candidate_v1 candidate;
    if (!bfr_load_cas_candidate(workspace, action->candidate_root_sha3,
                                &candidate))
        return ZCL_ERR(-1, "review claim guard: CAS candidate verify failed");
    char author_hex[BUILD_FABRIC_ID_HEX + 1];
    zcl_hex_encode(candidate.author_pubkey, 32u, author_hex);
    if (strcmp(worker_signer_pubkey, author_hex) == 0)
        return ZCL_ERR(-1, "candidate author cannot claim own review request");
    return ZCL_OK;
}

struct zcl_result build_fabric_review_request_from_ready(
    struct node_db *ndb, const char *action_id,
    const char *expected_base_source_root_sha3, int64_t now,
    struct build_fabric_review_request *out)
{
    if (out)
        memset(out, 0, sizeof(*out));
    if (!ndb || !ndb->open || !bfr_hex64_valid(action_id) ||
        now <= 0 || !out)
        return ZCL_ERR(-1, "review bridge requires exact inputs");

    struct db_build_proof_event ready_event;
    struct db_build_action base_action;
    struct db_build_job base_job;
    ZCL_CHECK(bfr_load_ready_base(ndb, action_id, &ready_event, &base_action,
                                  &base_job));

    struct vcs_zcode_task_v1 task;
    struct vcs_zcode_candidate_v1 candidate;
    struct vcs_zcode_proof_policy_v1 policy;
    if (!bfr_load_cas_task_candidate_policy(ready_event.workspace, &base_action,
                                            now, &task, &candidate, &policy))
        return ZCL_ERR(-1, "cannot verify CAS task, candidate, and policy");
    ZCL_CHECK(bfr_check_fresh_source_and_task(
        ndb, &ready_event, &base_job, &base_action, &task, &candidate,
        expected_base_source_root_sha3));

    char binding[65];
    ZCL_CHECK(bfr_review_binding(ndb, &ready_event, &base_action, &policy, now, binding));
    struct db_build_job review_job;
    struct db_build_action review_action;
    ZCL_CHECK(bfr_build_review_plan(&base_action, &base_job, now, &review_job,
                                    &review_action));

    struct db_build_proof_event review_event;
    bool created = false;
    ZCL_CHECK(bfr_ensure_review_persisted(
        ndb, &ready_event, &review_job, &review_action, binding, now, &review_event,
        &created));
    bfr_fill_result(action_id, &review_action, &review_event, &candidate,
                    created, out);
    return ZCL_OK;
}
