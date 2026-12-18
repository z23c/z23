/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: CAS-authoritative ZCODE lane promotion over the ZBuild ledger. */

#include "services/zcode_lane_service.h"

#include "base/bytes.h"
#include "base/hex.h"
#include "crypto/sha3.h"
#include "hotswap/hotswap_service.h"
#include "models/build_fabric.h"
#include "models/zcode_lane.h"
#include "services/build_fabric_service.h"
#include "services/zcode_lane_view_service.h"
#include "vcs/vcs_object.h"
#include "vcs/zcode_dev.h"
#include "vcs/zcode_lane.h"
#include "vcs/zcode_task_authority.h"
#include "vcs/zcode_task_index.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static bool lane_load_raw(const char *workspace, const char *hex, size_t limit,
                          uint8_t **wire, size_t *wire_len, uint8_t root[32])
{
    return zcl_hex_decode_lower(hex, root, 32) &&
           vcs_object_load_raw_readonly_bounded(
               workspace, root, limit, wire, wire_len) == 0;
}

/* Every lane, PROVEN included, is judged by the task's acceptance tests. A
 * candidate that edited them is refused by name, not promoted. */
static struct zcl_result lane_acceptance_authority(
    const char *workspace, const struct vcs_zcode_task_v1 *task,
    const struct vcs_zcode_candidate_v1 *candidate)
{
    enum vcs_zcode_task_authority_result result =
        vcs_zcode_task_authority_validate_for_candidate(
            workspace, task, candidate);
    if (result == VCS_ZCODE_TASK_AUTHORITY_ACCEPTANCE_TESTS_MODIFIED)
        return ZCL_ERR(-1, "lane-candidate-modified-acceptance-tests");
    return result == VCS_ZCODE_TASK_AUTHORITY_OK
        ? ZCL_OK : ZCL_ERR(-1, "lane-task-authority-invalid");
}

static struct zcl_result lane_load_context(
    const char *workspace, const struct db_build_action *action,
    struct vcs_zcode_task_v1 *task,
    struct vcs_zcode_candidate_v1 *candidate,
    struct vcs_zcode_proof_policy_v1 *policy)
{
    uint8_t *wire = NULL, root[32], checked[32]; size_t wire_len = 0;
    if (!lane_load_raw(workspace, action->task_root_sha3, VCS_ZCODE_TASK_WIRE_BYTES,
                       &wire, &wire_len, root) ||
        vcs_zcode_task_parse(wire, wire_len, task) != VCS_ZCODE_DEV_OK ||
        vcs_zcode_task_root(task, checked) != VCS_ZCODE_DEV_OK ||
        memcmp(root, checked, 32) != 0) {
        free(wire); return ZCL_ERR(-1, "lane-task-cas-invalid");
    }
    free(wire); wire = NULL;
    if (!lane_load_raw(workspace, action->candidate_root_sha3,
                       VCS_ZCODE_CANDIDATE_WIRE_BYTES,
                       &wire, &wire_len, root) ||
        vcs_zcode_candidate_parse(wire, wire_len, candidate) !=
            VCS_ZCODE_DEV_OK ||
        vcs_zcode_candidate_root(candidate, checked) != VCS_ZCODE_DEV_OK ||
        memcmp(root, checked, 32) != 0) {
        free(wire); return ZCL_ERR(-1, "lane-candidate-cas-invalid");
    }
    free(wire); wire = NULL;
    if (!lane_load_raw(workspace, action->proof_policy_root_sha3,
                       VCS_ZCODE_PROOF_POLICY_WIRE_BYTES,
                       &wire, &wire_len, root) ||
        vcs_zcode_proof_policy_parse(wire, wire_len, policy) !=
            VCS_ZCODE_DEV_OK ||
        vcs_zcode_proof_policy_root(policy, checked) != VCS_ZCODE_DEV_OK ||
        memcmp(root, checked, 32) != 0) {
        free(wire); return ZCL_ERR(-1, "lane-policy-cas-invalid");
    }
    free(wire);
    return lane_acceptance_authority(workspace, task, candidate);
}

static bool lane_load_receipt(
    const char *workspace, const char *receipt_hex,
    struct vcs_zcode_lane_receipt_v1 *receipt)
{
    uint8_t root[32], checked[32], *wire = NULL; size_t wire_len = 0;
    bool ok = lane_load_raw(workspace, receipt_hex, VCS_ZCODE_LANE_WIRE_BYTES,
                            &wire, &wire_len, root) &&
        vcs_zcode_lane_receipt_parse(wire, wire_len, receipt) ==
            VCS_ZCODE_DEV_OK &&
        vcs_zcode_lane_receipt_id(receipt, checked) == VCS_ZCODE_DEV_OK &&
        memcmp(root, checked, 32) == 0 &&
        vcs_zcode_lane_receipt_verify(receipt, receipt->signer_pubkey) ==
            VCS_ZCODE_DEV_OK;
    free(wire);
    return ok;
}

static bool lane_render(const struct zcode_lane_view_service_v1 *service,
                        uint8_t lane, struct zcode_lane_view_result_v1 *view)
{
    memset(view, 0, sizeof(*view));
    return service->render(lane, view) && view->valid &&
        view->lane_name[0] && memchr(view->lane_name, 0, sizeof(view->lane_name)) &&
        view->capability[0] && memchr(view->capability, 0, sizeof(view->capability)) &&
        view->next_action[0] && memchr(view->next_action, 0, sizeof(view->next_action));
}

static bool lane_view_resolve(int lane, struct zcode_lane_view_result_v1 *view,
                              uint32_t *generation)
{
    if (!view || !generation || lane < VCS_ZCODE_LANE_FRONTIER ||
        lane > VCS_ZCODE_LANE_PROVEN)
        return false;
    *generation = zcl_hotswap_service_generation();
    struct zcl_hotswap_service_lease lease = {0};
    const struct zcode_lane_view_service_v1 *service =
        zcl_hotswap_service_acquire(ZCODE_LANE_VIEW_SERVICE_ID, &lease);
    if (!service) service = zcode_lane_view_service_builtin();
    bool rendered = lane_render(service, (uint8_t)lane, view);
    zcl_hotswap_service_release(&lease);
    return rendered && *generation == zcl_hotswap_service_generation() &&
        strcmp(view->lane_name, vcs_zcode_lane_name((uint8_t)lane)) == 0;
}

static void lane_status_from_row(
    const struct db_zcode_lane_receipt *row,
    const struct zcode_lane_view_result_v1 *view, uint32_t generation,
    struct zcode_lane_status *out)
{
    memset(out, 0, sizeof(*out));
    out->lane = row->lane;
    (void)snprintf(out->lane_name, sizeof(out->lane_name), "%.15s",
                   view->lane_name);
    (void)snprintf(out->source_root_sha3, sizeof(out->source_root_sha3),
                   "%s", row->source_root_sha3);
    (void)snprintf(out->task_root_sha3, sizeof(out->task_root_sha3),
                   "%s", row->task_root_sha3);
    (void)snprintf(out->candidate_root_sha3, sizeof(out->candidate_root_sha3),
                   "%s", row->candidate_root_sha3);
    (void)snprintf(out->proof_policy_root_sha3,
                   sizeof(out->proof_policy_root_sha3), "%s",
                   row->proof_policy_root_sha3);
    (void)snprintf(out->proof_set_root_sha3,
                   sizeof(out->proof_set_root_sha3), "%s",
                   row->proof_set_root_sha3);
    (void)snprintf(out->receipt_root_sha3, sizeof(out->receipt_root_sha3),
                   "%s", row->receipt_id);
    (void)snprintf(out->prior_receipt_root_sha3,
                   sizeof(out->prior_receipt_root_sha3), "%s",
                   row->prior_receipt_root_sha3);
    (void)snprintf(out->signer_pubkey, sizeof(out->signer_pubkey), "%s",
                   row->signer_pubkey);
    out->created_at = row->created_at;
    out->view_service_generation = generation;
    (void)snprintf(out->capability, sizeof(out->capability), "%s",
                   view->capability);
    (void)snprintf(out->next_action, sizeof(out->next_action), "%s",
                   view->next_action);
}

static bool lane_row_matches_receipt(
    const struct db_zcode_lane_receipt *row,
    const struct vcs_zcode_lane_receipt_v1 *receipt)
{
    char hex[65];
    zcl_hex_encode(receipt->source_root, 32, hex);
    if (strcmp(hex, row->source_root_sha3) != 0) return false;
    zcl_hex_encode(receipt->task_root, 32, hex);
    if (strcmp(hex, row->task_root_sha3) != 0) return false;
    zcl_hex_encode(receipt->candidate_root, 32, hex);
    if (strcmp(hex, row->candidate_root_sha3) != 0) return false;
    zcl_hex_encode(receipt->proof_policy_root, 32, hex);
    if (strcmp(hex, row->proof_policy_root_sha3) != 0) return false;
    zcl_hex_encode(receipt->proof_set_root, 32, hex);
    if ((zcl_bytes_any_set(receipt->proof_set_root, 32) &&
         strcmp(hex, row->proof_set_root_sha3) != 0) ||
        (!zcl_bytes_any_set(receipt->proof_set_root, 32) &&
         row->proof_set_root_sha3[0]))
        return false;
    zcl_hex_encode(receipt->prior_receipt_root, 32, hex);
    if ((zcl_bytes_any_set(receipt->prior_receipt_root, 32) &&
         strcmp(hex, row->prior_receipt_root_sha3) != 0) ||
        (!zcl_bytes_any_set(receipt->prior_receipt_root, 32) &&
         row->prior_receipt_root_sha3[0]))
        return false;
    zcl_hex_encode(receipt->signer_pubkey, 32, hex);
    if (strcmp(hex, row->signer_pubkey) != 0) return false;
    return receipt->lane == row->lane &&
           receipt->created_unix == row->created_at;
}

struct zcl_result zcode_lane_find(
    struct node_db *ndb, const char *workspace,
    const char *source_root_sha3, struct zcode_lane_status *out)
{
    if (out) memset(out, 0, sizeof(*out));
    struct db_zcode_lane_receipt row;
    struct vcs_zcode_lane_receipt_v1 receipt;
    if (!ndb || !ndb->open || !workspace || !source_root_sha3 || !out ||
        !db_zcode_lane_latest(ndb, source_root_sha3, &row))
        return ZCL_ERR(-1, "zcode-lane-not-found: cannot find the saved progress; check the workspace, source ID, and open database");
    if (!lane_load_receipt(workspace, row.receipt_id, &receipt) ||
        !lane_row_matches_receipt(&row, &receipt))
        return ZCL_ERR(-1, "zcode-lane-projection-or-cas-corrupt: saved progress could not be verified; check the workspace and its stored receipt before continuing");
    struct zcode_lane_view_result_v1 view;
    uint32_t generation = 0;
    if (!lane_view_resolve(row.lane, &view, &generation))
        return ZCL_ERR(-1, "zcode-lane-view-mismatch: saved progress could not be displayed; check that the installed tools support this progress stage");
    lane_status_from_row(&row, &view, generation, out);
    return ZCL_OK;
}

static void accepted_worker_id(
    const uint8_t signer[32], uint8_t root[32], char hex[65])
{
    static const char domain[] = "zcl.build_worker.v1";
    struct sha3_256_ctx sha;
    sha3_256_init(&sha);
    sha3_256_write(&sha, (const uint8_t *)domain, sizeof(domain));
    sha3_256_write(&sha, signer, 32);
    sha3_256_finalize(&sha, root);
    zcl_hex_encode(root, 32, hex);
}

static bool accepted_signer_current(
    struct node_db *ndb, const uint8_t signer[32], int64_t now,
    char worker_id_out[65])
{
    uint8_t worker_root[32];
    char worker_id[65], signer_hex[65];
    struct db_build_worker worker;
    accepted_worker_id(signer, worker_root, worker_id);
    zcl_hex_encode(signer, 32, signer_hex);
    bool current = db_build_worker_find(ndb, worker_id, &worker) &&
        strcmp(worker.signer_pubkey, signer_hex) == 0 &&
        worker.approved && !worker.revoked &&
        (worker.expires_at == 0 || now < worker.expires_at);
    if (current && worker_id_out)
        (void)snprintf(worker_id_out, 65, "%s", worker_id);
    return current;
}

static void accepted_row_from_receipt(
    const struct vcs_zcode_lane_receipt_v1 *receipt,
    const uint8_t root[32], struct db_zcode_lane_receipt *row)
{
    memset(row, 0, sizeof(*row));
    zcl_hex_encode(root, 32, row->receipt_id);
    zcl_hex_encode(receipt->source_root, 32, row->source_root_sha3);
    zcl_hex_encode(receipt->task_root, 32, row->task_root_sha3);
    zcl_hex_encode(receipt->candidate_root, 32, row->candidate_root_sha3);
    zcl_hex_encode(receipt->proof_policy_root, 32,
                   row->proof_policy_root_sha3);
    if (receipt->lane != VCS_ZCODE_LANE_FRONTIER) {
        zcl_hex_encode(receipt->proof_set_root, 32,
                       row->proof_set_root_sha3);
        zcl_hex_encode(receipt->prior_receipt_root, 32,
                       row->prior_receipt_root_sha3);
    }
    zcl_hex_encode(receipt->signer_pubkey, 32, row->signer_pubkey);
    row->lane = receipt->lane;
    row->created_at = receipt->created_unix;
}

static bool accepted_projection_row(
    struct node_db *ndb, const struct vcs_zcode_lane_receipt_v1 *receipt,
    const uint8_t root[32], bool save)
{
    struct db_zcode_lane_receipt expected, stored;
    accepted_row_from_receipt(receipt, root, &expected);
    if (save && !db_zcode_lane_receipt_save(ndb, &expected))
        return false;
    return db_zcode_lane_receipt_find(ndb, expected.receipt_id, &stored) &&
        lane_row_matches_receipt(&stored, receipt);
}

static size_t accepted_projection_count(struct node_db *ndb,
                                        const uint8_t *const roots[3])
{
    size_t present = 0;
    for (size_t i = 0; i < 3; i++) {
        char hex[65];
        struct db_zcode_lane_receipt row;
        zcl_hex_encode(roots[i], 32, hex);
        if (db_zcode_lane_receipt_find(ndb, hex, &row)) present++;
    }
    return present;
}

static struct zcl_result accepted_projection_begin(
    struct node_db *ndb, const uint8_t *const roots[3])
{
    if (!node_db_begin_immediate(ndb))
        return ZCL_ERR(-1, "accepted-lane-projection-busy");
    if (accepted_projection_count(ndb, roots) == 0) return ZCL_OK;
    (void)node_db_rollback(ndb);
    return ZCL_ERR(-1, "accepted-lane-projection-changed");
}

static bool accepted_projection_verify(
    struct node_db *ndb, const struct vcs_zcode_accepted_work_v1 *accepted,
    const uint8_t *const roots[3], bool save)
{
    const struct vcs_zcode_lane_receipt_v1 *receipts[] = {
        &accepted->frontier, &accepted->candidate_lane, &accepted->proven,
    };
    for (size_t i = 0; i < 3; i++) {
        if (!accepted_projection_row(ndb, receipts[i], roots[i], save))
            return false; // raw-return-ok: caller rolls back and reports projection disagreement.
    }
    return true;
}

static struct zcl_result accepted_projection_check_snapshot(
    struct node_db *ndb, const struct vcs_zcode_accepted_work_v1 *accepted,
    bool rebuild, bool *rebuilt, bool own_snapshot)
{
    const uint8_t *roots[] = {
        accepted->frontier_root, accepted->candidate_lane_root,
        accepted->accepted_work_root,
    };
    if (own_snapshot && !node_db_begin(ndb))
        return ZCL_ERR(-1, "accepted-lane-projection-busy");
    size_t present = accepted_projection_count(ndb, roots);
    bool save = present == 0 && rebuild;
    if (present != 3) {
        if (own_snapshot && !node_db_rollback(ndb))
            return ZCL_ERR(-1, "accepted-lane-projection-rollback-failed");
        if (present != 0)
            return ZCL_ERR(-1, "accepted-lane-projection-partial");
        if (!save)
            return ZCL_ERR(-1, "accepted-lane-projection-absent");
        if (!own_snapshot)
            return ZCL_ERR(-1, "accepted-lane-projection-busy");
        /* Recount under the write lock before rebuilding. */
        ZCL_CHECK(accepted_projection_begin(ndb, roots));
    }
    if (!accepted_projection_verify(ndb, accepted, roots, save) ||
        (own_snapshot && !node_db_commit(ndb))) {
        if (own_snapshot) (void)node_db_rollback(ndb);
        return ZCL_ERR(-1, "accepted-lane-projection-cas-disagreement");
    }
    if (rebuilt) *rebuilt = save;
    return ZCL_OK;
}

static struct zcl_result accepted_projection_check(
    struct node_db *ndb, const struct vcs_zcode_accepted_work_v1 *accepted,
    bool rebuild, bool *rebuilt)
{
    sqlite3_mutex *conn = sqlite3_db_mutex(ndb->db);
    sqlite3_mutex_enter(conn);
    bool own_snapshot = sqlite3_get_autocommit(ndb->db) != 0;
    struct node_db_tx_owner owner;
    struct zcl_result result = ZCL_ERR(-1, "accepted-lane-projection-busy");
    /* The caller's transaction already supplies a snapshot for readback.
     * Leave its transaction boundary and pending writes to its owner. */
    if (own_snapshot || (node_db_tx_owner_get(ndb, &owner) &&
                         pthread_equal(owner.thread, pthread_self())))
        result = accepted_projection_check_snapshot(
            ndb, accepted, rebuild, rebuilt, own_snapshot);
    sqlite3_mutex_leave(conn);
    return result;
}

static struct zcl_result accepted_find_receipt(
    const struct vcs_zcode_task_index *index, const char *workspace,
    const char *source_root_sha3, const uint8_t source_root[32], int64_t now,
    struct zcode_accepted_work_status *out)
{
    size_t matches = 0;
    for (size_t i = 0; i < vcs_zcode_task_index_lane_count(index); i++) {
        const struct vcs_zcode_task_lane_entry *lane =
            vcs_zcode_task_index_lane_at(index, i);
        uint8_t accepted_root[32];
        struct vcs_zcode_accepted_work_v1 accepted;
        if (!lane || lane->lane != VCS_ZCODE_LANE_PROVEN ||
            strcmp(lane->source_root_hex, source_root_sha3) != 0 ||
            !zcl_hex_decode_lower(
                lane->receipt_root_hex, accepted_root, 32) ||
            !vcs_zcode_accepted_work_resolve(
                workspace, accepted_root, now, &accepted) ||
            memcmp(accepted.proven.source_root, source_root, 32) != 0)
            continue;
        if (matches == 0) out->accepted = accepted;
        matches++;
    }
    if (matches != 1)
        return ZCL_ERR(-1, matches > 1
            ? "accepted-work-source-ambiguous"
            : "accepted-work-not-human-accepted");
    return ZCL_OK;
}

static const char accepted_proof_mismatch[] =
    "accepted-work-proof-set-or-policy-mismatch";

static struct zcl_result accepted_find_action(
    struct node_db *ndb, const char *workspace, int64_t now,
    struct zcode_accepted_work_status *out)
{
    char task_hex[65], candidate_hex[65], policy_hex[65], proof_hex[65];
    zcl_hex_encode(out->accepted.task_root, 32, task_hex);
    zcl_hex_encode(out->accepted.candidate_root, 32, candidate_hex);
    zcl_hex_encode(out->accepted.proof_policy_root, 32, policy_hex);
    zcl_hex_encode(out->accepted.proof_set_root, 32, proof_hex);
    enum { ACCEPTED_ACTION_MAX = 64 };
    struct db_build_action actions[ACCEPTED_ACTION_MAX + 1];
    int action_count = db_build_candidate_actions(
        ndb, task_hex, candidate_hex, policy_hex, actions,
        ACCEPTED_ACTION_MAX + 1);
    if (action_count <= 0 || action_count > ACCEPTED_ACTION_MAX) {
        return ZCL_ERR(-1, "accepted-work-action-projection-mismatch");
    }
    bool evaluated = false;
    for (int i = 0; i < action_count; i++) {
        struct build_fabric_proof_evaluation evaluation = {0};
        if (build_fabric_proof_evaluate(
                ndb, workspace, actions[i].action_id, now, &evaluation).ok &&
            evaluation.policy_satisfied &&
            strcmp(evaluation.proof_set_root_sha3, proof_hex) == 0) {
            size_t action_id_len = strlen(actions[i].action_id);
            if (action_id_len != sizeof(out->action_id) - 1)
                continue;
            if (!evaluated)
                memcpy(out->action_id, actions[i].action_id,
                       action_id_len + 1);
            evaluated = true;
        }
    }
    if (!evaluated) {
        return ZCL_ERR(-1, "%s", accepted_proof_mismatch);
    }
    return ZCL_OK;
}

static struct zcl_result accepted_find_qualified(
    struct node_db *ndb, const char *workspace,
    const char *source_root_sha3, const uint8_t source_root[32], int64_t now,
    bool rebuild_projection, struct zcode_accepted_work_status *staged)
{
    struct vcs_zcode_task_index *index =
        vcs_zcode_task_index_build(workspace, now);
    if (!index) return ZCL_ERR(-1, "accepted-work-index-failed");
    struct zcl_result result = accepted_find_receipt(
        index, workspace, source_root_sha3, source_root, now, staged);
    vcs_zcode_task_index_free(index);
    if (!result.ok) return result;
    result = accepted_find_action(ndb, workspace, now, staged);
    if (!result.ok) return result;
    if (!accepted_signer_current(ndb, staged->accepted.expected_signer,
                                 now, staged->worker_id))
        return ZCL_ERR(-1, "accepted-work-signer-unapproved-expired-or-revoked");
    return accepted_projection_check(ndb, &staged->accepted,
        rebuild_projection, &staged->projection_rebuilt);
}

struct zcl_result zcode_accepted_work_find(
    struct node_db *ndb, const char *workspace,
    const char *source_root_sha3, int64_t now,
    bool rebuild_projection, struct zcode_accepted_work_status *out)
{
    if (out) memset(out, 0, sizeof(*out));
    uint8_t source_root[32];
    if (!ndb || !ndb->open || !workspace || !source_root_sha3 ||
        !zcl_hex_decode_lower(source_root_sha3, source_root, 32) ||
        now <= 0 || !out)
        return ZCL_ERR(-1, "accepted-work-input-invalid");
    struct zcode_accepted_work_status staged = {0};
    struct zcl_result result = accepted_find_qualified(
        ndb, workspace, source_root_sha3, source_root, now,
        rebuild_projection, &staged);
    if (result.ok) *out = staged;
    /* A resolved receipt identifies the failed proof check. */
    else if (strcmp(result.message, accepted_proof_mismatch) == 0)
        memcpy(out->accepted.accepted_work_root, staged.accepted.accepted_work_root,
               sizeof(out->accepted.accepted_work_root));
    return result;
}

static bool accepted_exact_root(const uint8_t root[32], const char *hex)
{
    uint8_t expected[32];
    return hex && zcl_hex_decode_lower(hex, expected, sizeof(expected)) &&
        memcmp(root, expected, sizeof(expected)) == 0;
}

static struct zcl_result accepted_exact_action(
    struct node_db *ndb, const char *workspace, const char *action_id,
    const char *task_root, const char *candidate_root, const char *policy_root,
    const uint8_t proof_root[32], int64_t now)
{
    struct db_build_action action;
    if (!db_build_action_find(ndb, action_id, &action) ||
        strcmp(action.task_root_sha3, task_root) != 0 ||
        strcmp(action.candidate_root_sha3, candidate_root) != 0 ||
        strcmp(action.proof_policy_root_sha3, policy_root) != 0)
        return ZCL_ERR(-1, "accepted-work-exact-action-mismatch");
    struct build_fabric_proof_evaluation evaluation = {0};
    struct zcl_result result = build_fabric_proof_evaluate_readonly(
        ndb, workspace, action_id, now, &evaluation);
    if (!result.ok) return result;
    if (!evaluation.policy_satisfied ||
        !accepted_exact_root(proof_root, evaluation.proof_set_root_sha3))
        return ZCL_ERR(-1, "%s", accepted_proof_mismatch);
    return ZCL_OK;
}

static bool accepted_exact_inputs(
    struct node_db *ndb, const char *workspace, const char *accepted_root,
    const char *action_id, int64_t now, uint8_t root[32])
{
    uint8_t action_root[32];
    return ndb && ndb->open && workspace && accepted_root && action_id &&
        now > 0 && zcl_hex_decode_lower(accepted_root, root, 32) &&
        zcl_hex_decode_lower(action_id, action_root, sizeof(action_root));
}

struct zcl_result zcode_accepted_work_qualify_readonly(
    struct node_db *ndb, const char *workspace, const char *accepted_root,
    const char *task_root, const char *candidate_root, const char *policy_root,
    const char *action_id, int64_t now, struct zcode_accepted_work_status *out)
{
    if (out) memset(out, 0, sizeof(*out));
    uint8_t root[32];
    if (!out || !accepted_exact_inputs(ndb, workspace, accepted_root,
                                      action_id, now, root))
        return ZCL_ERR(-1, "accepted-work-input-invalid");
    struct zcode_accepted_work_status staged = {0};
    if (!vcs_zcode_accepted_work_resolve(workspace, root, now, &staged.accepted))
        return ZCL_ERR(-1, "accepted-work-exact-chain-unavailable");
    if (!accepted_exact_root(staged.accepted.task_root, task_root) ||
        !accepted_exact_root(staged.accepted.candidate_root, candidate_root) ||
        !accepted_exact_root(staged.accepted.proof_policy_root, policy_root) ||
        staged.accepted.proven.created_unix > now)
        return ZCL_ERR(-1, "accepted-work-exact-context-mismatch");
    struct zcl_result result = accepted_exact_action(ndb, workspace, action_id,
        task_root, candidate_root, policy_root, staged.accepted.proof_set_root, now);
    if (!result.ok) return result;
    if (!accepted_signer_current(ndb, staged.accepted.expected_signer, now,
                                staged.worker_id))
        return ZCL_ERR(-1, "accepted-work-signer-unapproved-expired-or-revoked");
    result = accepted_projection_check(ndb, &staged.accepted, false, NULL);
    if (!result.ok) return result;
    memcpy(staged.action_id, action_id, sizeof(staged.action_id));
    *out = staged;
    return ZCL_OK;
}

struct zcl_result zcode_publication_check_accepted_readonly(
    struct node_db *ndb, const char *workspace, const char *accepted_root,
    const char *task_root, const char *policy_root, const char *action_id,
    const struct vcs_zcode_publication_v1 *intent,
    const uint8_t expected_signer[32], int64_t now,
    struct zcode_accepted_work_status *out)
{
    if (out) memset(out, 0, sizeof(*out));
    if (!out || !intent || !expected_signer || now <= 0)
        return ZCL_ERR(-1, "publication-accepted-input-invalid");
    if (vcs_zcode_publication_verify(intent, expected_signer) != VCS_ZCODE_DEV_OK ||
        intent->created_unix > now)
        return ZCL_ERR(-1, "publication-signature-or-time-invalid");
    char candidate[65];
    zcl_hex_encode(intent->candidate_root, 32, candidate);
    struct zcode_accepted_work_status staged = {0};
    struct zcl_result result = zcode_accepted_work_qualify_readonly(ndb, workspace,
        accepted_root, task_root, candidate, policy_root, action_id, now, &staged);
    if (!result.ok) return result;
    if (memcmp(intent->proof_set_root, staged.accepted.proof_set_root, 32) != 0 ||
        intent->created_unix < staged.accepted.proven.created_unix)
        return ZCL_ERR(-1, "publication-accepted-proof-or-time-mismatch");
    *out = staged;
    return ZCL_OK;
}

struct zcl_result zcode_publication_store_accepted(
    struct node_db *ndb, const char *workspace, const char *accepted_root,
    const char *task_root, const char *policy_root, const char *action_id,
    const struct vcs_zcode_publication_v1 *intent,
    const uint8_t expected_signer[32], int64_t now,
    uint8_t out_root[32], struct zcode_accepted_work_status *out)
{
    if (out_root) memset(out_root, 0, 32);
    if (out) memset(out, 0, sizeof(*out));
    if (!out_root || !out)
        return ZCL_ERR(-1, "publication-store-output-invalid");
    struct zcode_accepted_work_status staged = {0};
    struct zcl_result result = zcode_publication_check_accepted_readonly(
        ndb, workspace, accepted_root, task_root, policy_root, action_id,
        intent, expected_signer, now, &staged);
    if (!result.ok) return result;
    if (!vcs_zcode_publication_store_verified(workspace, intent,
                                               expected_signer, out_root))
        return ZCL_ERR(-1, "publication-intent-persist-failed");
    *out = staged;
    return ZCL_OK;
}

struct zcl_result zcode_publication_attachment_store_accepted(
    struct node_db *ndb, const char *workspace, const char *accepted_root,
    const char *task_root, const char *policy_root, const char *action_id,
    const uint8_t publication_root[32],
    const struct vcs_zcode_publication_attachment_v1 *attachment,
    const uint8_t expected_signer[32], int64_t now,
    uint8_t out_root[32], struct zcode_accepted_work_status *out)
{
    if (out_root) memset(out_root, 0, 32);
    if (out) memset(out, 0, sizeof(*out));
    if (!out_root || !out || !publication_root || !attachment ||
        !expected_signer || now <= 0)
        return ZCL_ERR(-1, "publication-attachment-input-invalid");
    struct vcs_zcode_publication_v1 intent;
    if (!vcs_zcode_publication_load_verified(workspace, publication_root,
                                             expected_signer, &intent))
        return ZCL_ERR(-1, "publication-intent-not-persisted");
    if (memcmp(attachment->publication_root, publication_root, 32) != 0 ||
        attachment->created_unix > now ||
        vcs_zcode_publication_attachment_verify(attachment,
            expected_signer) != VCS_ZCODE_DEV_OK)
        return ZCL_ERR(-1, "publication-attachment-signature-or-binding-invalid");
    struct zcode_accepted_work_status staged = {0};
    struct zcl_result result = zcode_publication_check_accepted_readonly(
        ndb, workspace, accepted_root, task_root, policy_root, action_id,
        &intent, expected_signer, now, &staged);
    if (!result.ok) return result;
    if (!vcs_zcode_publication_attachment_store_verified(workspace, attachment,
            expected_signer, out_root))
        return ZCL_ERR(-1, "publication-attachment-persist-failed");
    *out = staged;
    return ZCL_OK;
}

static struct zcl_result lane_prior_validate(
    const char *workspace, const struct db_zcode_lane_receipt *prior,
    const struct vcs_zcode_task_v1 *task,
    const struct vcs_zcode_candidate_v1 *candidate,
    const struct vcs_zcode_proof_policy_v1 *policy,
    const uint8_t signer_pubkey[32])
{
    struct vcs_zcode_lane_receipt_v1 receipt;
    if (!lane_load_receipt(workspace, prior->receipt_id, &receipt) ||
        !lane_row_matches_receipt(prior, &receipt) ||
        vcs_zcode_lane_receipt_validate_for_candidate(
            &receipt, task, candidate, policy) != VCS_ZCODE_DEV_OK ||
        memcmp(receipt.signer_pubkey, signer_pubkey, 32) != 0)
        return ZCL_ERR(-1, "prior-lane-receipt-invalid-or-wrong-signer");
    return ZCL_OK;
}

static bool lane_advance_inputs_valid(
    struct node_db *ndb, const char *workspace, const char *action_id,
    int target_lane, int64_t now, const uint8_t signer_secret[32],
    const uint8_t signer_pubkey[32], const struct zcode_lane_status *out)
{
    return ndb && ndb->open && workspace && action_id && now > 0 &&
        signer_secret && signer_pubkey && out &&
        target_lane >= VCS_ZCODE_LANE_FRONTIER &&
        target_lane <= VCS_ZCODE_LANE_PROVEN;
}

static struct zcl_result lane_advance_replay_context(
    int target_lane, const struct db_zcode_lane_receipt *prior,
    const struct db_build_action *action)
{
    if (prior->lane > target_lane)
        return ZCL_ERR(-1, "lane-downgrade-refused");
    if (strcmp(prior->task_root_sha3, action->task_root_sha3) != 0 ||
        strcmp(prior->candidate_root_sha3,
               action->candidate_root_sha3) != 0 ||
        strcmp(prior->proof_policy_root_sha3,
               action->proof_policy_root_sha3) != 0)
        return ZCL_ERR(-1, "lane-idempotency-context-mismatch");
    return ZCL_OK;
}

static struct zcl_result lane_advance_authority_gate(
    struct node_db *ndb, int target_lane, int64_t now,
    const uint8_t signer_pubkey[32],
    const struct vcs_zcode_task_v1 *task,
    const struct vcs_zcode_candidate_v1 *candidate)
{
    if (memcmp(candidate->author_pubkey, signer_pubkey, 32) != 0)
        return ZCL_ERR(-1, "lane-signer-is-not-candidate-work-authority");
    /* FRONTIER admission precedes the first build-worker claim, so its
     * candidate-author key is pinned above but is not live-ledger-approved
     * until execution begins. Any proof-bearing promotion must use the
     * current, non-revoked worker authority. */
    if (target_lane != VCS_ZCODE_LANE_FRONTIER &&
        !accepted_signer_current(ndb, signer_pubkey, now, NULL))
        return ZCL_ERR(-1, "lane-signer-unapproved-expired-or-revoked");
    if (vcs_zcode_candidate_validate_for_task(task, candidate, now) !=
            VCS_ZCODE_DEV_OK)
        return ZCL_ERR(-1, "lane-candidate-stale-or-expired");
    return ZCL_OK;
}

static struct zcl_result lane_advance_sequence_gate(
    int target_lane, bool have_prior,
    const struct db_zcode_lane_receipt *prior)
{
    if ((!have_prior && target_lane != VCS_ZCODE_LANE_FRONTIER) ||
        (have_prior && target_lane != prior->lane + 1))
        return ZCL_ERR(-1, "lane-transition-must-be-sequential");
    return ZCL_OK;
}

static struct zcl_result lane_advance_time_gate(
    bool have_prior, const struct db_zcode_lane_receipt *prior, int64_t now)
{
    if (have_prior && now < prior->created_at)
        return ZCL_ERR(-1, "lane-promotion-time-precedes-prior-receipt");
    return ZCL_OK;
}

static struct zcl_result lane_projection_finish(
    struct node_db *ndb, struct zcl_result result, uint32_t view_generation)
{
    if (result.ok && view_generation != zcl_hotswap_service_generation())
        result = ZCL_ERR(-1, "lane-view-mismatch");
    if (result.ok) {
        if (node_db_commit(ndb)) return ZCL_OK;
        result = ZCL_ERR(-1, "lane-projection-commit-failed");
    }
    (void)node_db_rollback(ndb);
    return result;
}

static struct zcl_result lane_advance_replay(
    struct node_db *ndb, const char *workspace, int target_lane, int64_t now,
    const struct db_zcode_lane_receipt *prior, const struct db_build_action *action,
    const struct vcs_zcode_task_v1 *task,
    const struct vcs_zcode_candidate_v1 *candidate,
    const struct vcs_zcode_proof_policy_v1 *policy,
    const uint8_t signer_pubkey[32],
    const struct zcode_lane_view_result_v1 *view, uint32_t view_generation,
    struct zcode_lane_status *out)
{
    /* A deferred read snapshot would hide an advance during validation.
     * Hold the writer lock from the latest-row check to the commit. */
    if (!node_db_begin_immediate(ndb))
        return ZCL_ERR(-1, "lane-projection-busy");
    struct db_zcode_lane_receipt latest;
    struct zcl_result result = ZCL_ERR(-1, "lane-prior-changed");
    if (db_zcode_lane_latest(ndb, prior->source_root_sha3, &latest) &&
        strcmp(latest.receipt_id, prior->receipt_id) == 0) {
        result = lane_advance_replay_context(target_lane, &latest, action);
        if (result.ok) result = lane_advance_time_gate(true, &latest, now);
        if (result.ok)
            result = lane_prior_validate(
                workspace, &latest, task, candidate, policy, signer_pubkey);
    }
    result = lane_projection_finish(ndb, result, view_generation);
    if (result.ok) lane_status_from_row(&latest, view, view_generation, out);
    return result;
}

static struct zcl_result lane_advance_proof_gate(
    int target_lane, const struct vcs_zcode_proof_policy_v1 *policy,
    const struct build_fabric_proof_evaluation *evaluation)
{
    if (target_lane == VCS_ZCODE_LANE_FRONTIER)
        return ZCL_OK;
    bool candidate_ready = evaluation->compile_satisfied &&
        (!(policy->required_proofs & VCS_ZCODE_PROOF_TEST) ||
         evaluation->test_satisfied);
    if (target_lane == VCS_ZCODE_LANE_CANDIDATE && !candidate_ready)
        return ZCL_ERR(-1, "candidate-fast-proof-policy-unsatisfied");
    if (target_lane == VCS_ZCODE_LANE_PROVEN &&
        !evaluation->policy_satisfied)
        return ZCL_ERR(-1, "proven-proof-policy-unsatisfied");
    return ZCL_OK;
}


static struct zcl_result lane_receipt_nonfrontier_roots(
    int target_lane, const struct build_fabric_proof_evaluation *evaluation,
    const struct db_zcode_lane_receipt *prior,
    struct vcs_zcode_lane_receipt_v1 *receipt)
{
    if (target_lane == VCS_ZCODE_LANE_FRONTIER)
        return ZCL_OK;
    if (!zcl_hex_decode_lower(evaluation->proof_set_root_sha3,
                              receipt->proof_set_root, 32) ||
        !zcl_hex_decode_lower(prior->receipt_id,
                              receipt->prior_receipt_root, 32))
        return ZCL_ERR(-1, "lane-proof-or-prior-root-invalid");
    return ZCL_OK;
}

static struct zcl_result lane_receipt_seal_or_refuse(
    struct vcs_zcode_lane_receipt_v1 *receipt,
    const uint8_t signer_secret[32], const uint8_t signer_pubkey[32],
    const struct vcs_zcode_task_v1 *task,
    const struct vcs_zcode_candidate_v1 *candidate,
    const struct vcs_zcode_proof_policy_v1 *policy)
{
    if (vcs_zcode_lane_receipt_seal(
            receipt, signer_secret, signer_pubkey) != VCS_ZCODE_DEV_OK ||
        vcs_zcode_lane_receipt_validate_for_candidate(
            receipt, task, candidate, policy) != VCS_ZCODE_DEV_OK)
        return ZCL_ERR(-1, "lane-receipt-seal-refused");
    return ZCL_OK;
}

static struct zcl_result lane_receipt_store_cas(
    const char *workspace, const struct vcs_zcode_lane_receipt_v1 *receipt,
    char root_hex[65])
{
    uint8_t wire[VCS_ZCODE_LANE_WIRE_BYTES], root[32];
    if (vcs_zcode_lane_receipt_serialize(receipt, wire) != VCS_ZCODE_DEV_OK ||
        vcs_zcode_lane_receipt_id(receipt, root) != VCS_ZCODE_DEV_OK)
        return ZCL_ERR(-1, "lane-receipt-encoding-failed");
    zcl_hex_encode(root, 32, root_hex);
    if (!vcs_object_put_addressed(workspace, root, wire, sizeof(wire)))
        return ZCL_ERR(-1, "lane-receipt-cas-store-failed");
    struct vcs_zcode_lane_receipt_v1 persisted_receipt;
    uint8_t persisted_wire[VCS_ZCODE_LANE_WIRE_BYTES];
    if (!lane_load_receipt(workspace, root_hex, &persisted_receipt) ||
        vcs_zcode_lane_receipt_serialize(
            &persisted_receipt, persisted_wire) != VCS_ZCODE_DEV_OK ||
        memcmp(persisted_wire, wire, sizeof(wire)) != 0)
        return ZCL_ERR(-1, "lane-receipt-cas-readback-mismatch");
    return ZCL_OK;
}

static void lane_advance_row_fill(
    int target_lane, const struct db_build_action *action,
    const struct build_fabric_proof_evaluation *evaluation,
    const struct db_zcode_lane_receipt *prior, const char *source_hex,
    const uint8_t signer_pubkey[32], const char *root_hex,
    struct db_zcode_lane_receipt *row)
{
    (void)snprintf(row->receipt_id, sizeof(row->receipt_id), "%s", root_hex);
    (void)snprintf(row->source_root_sha3, sizeof(row->source_root_sha3),
                   "%s", source_hex);
    (void)snprintf(row->task_root_sha3, sizeof(row->task_root_sha3), "%s",
                   action->task_root_sha3);
    (void)snprintf(row->candidate_root_sha3,
                   sizeof(row->candidate_root_sha3), "%s",
                   action->candidate_root_sha3);
    (void)snprintf(row->proof_policy_root_sha3,
                   sizeof(row->proof_policy_root_sha3), "%s",
                   action->proof_policy_root_sha3);
    if (target_lane != VCS_ZCODE_LANE_FRONTIER) {
        (void)snprintf(row->proof_set_root_sha3,
                       sizeof(row->proof_set_root_sha3), "%s",
                       evaluation->proof_set_root_sha3);
        (void)snprintf(row->prior_receipt_root_sha3,
                       sizeof(row->prior_receipt_root_sha3), "%s",
                       prior->receipt_id);
    }
    zcl_hex_encode(signer_pubkey, 32, row->signer_pubkey);
}

static struct zcl_result lane_projection_store_and_verify(
    struct node_db *ndb, const struct db_zcode_lane_receipt *row,
    const char *root_hex, const struct vcs_zcode_lane_receipt_v1 *receipt,
    struct db_zcode_lane_receipt *stored)
{
    struct db_zcode_lane_receipt latest;
    bool found = db_zcode_lane_latest(ndb, row->source_root_sha3, &latest);
    if (found != (row->lane != VCS_ZCODE_LANE_FRONTIER) ||
        (found && (latest.lane != row->lane - 1 ||
                   strcmp(latest.receipt_id, row->prior_receipt_root_sha3) != 0)))
        return ZCL_ERR(-1, "lane-prior-changed");
    if (!db_zcode_lane_receipt_save(ndb, row))
        return ZCL_ERR(-1, "lane-receipt-projection-save-failed");
    if (!db_zcode_lane_receipt_find(ndb, root_hex, stored) ||
        !lane_row_matches_receipt(stored, receipt))
        return ZCL_ERR(-1, "lane-receipt-projection-verify-failed");
    return ZCL_OK;
}

static struct zcl_result lane_advance_receipt(
    const char *workspace, int target_lane,
    const struct db_build_action *action,
    const struct vcs_zcode_task_v1 *task,
    const struct vcs_zcode_candidate_v1 *candidate,
    const struct vcs_zcode_proof_policy_v1 *policy,
    const struct build_fabric_proof_evaluation *evaluation,
    const struct db_zcode_lane_receipt *prior,
    const uint8_t signer_secret[32], const uint8_t signer_pubkey[32],
    struct vcs_zcode_lane_receipt_v1 *receipt, char root_hex[65])
{
    struct zcl_result proof = lane_advance_proof_gate(
        target_lane, policy, evaluation);
    if (!proof.ok) return proof;
    memcpy(receipt->source_root, candidate->candidate_source_root, 32);
    (void)zcl_hex_decode_lower(action->task_root_sha3, receipt->task_root, 32);
    (void)zcl_hex_decode_lower(
        action->candidate_root_sha3, receipt->candidate_root, 32);
    (void)zcl_hex_decode_lower(
        action->proof_policy_root_sha3, receipt->proof_policy_root, 32);
    struct zcl_result roots = lane_receipt_nonfrontier_roots(
        target_lane, evaluation, prior, receipt);
    if (!roots.ok) return roots;
    struct zcl_result sealed = lane_receipt_seal_or_refuse(
        receipt, signer_secret, signer_pubkey, task, candidate, policy);
    if (!sealed.ok) return sealed;
    return lane_receipt_store_cas(workspace, receipt, root_hex);
}

static struct zcl_result lane_advance_project(
    struct node_db *ndb, int target_lane, int64_t now,
    const struct db_build_action *action,
    const struct build_fabric_proof_evaluation *evaluation,
    const struct db_zcode_lane_receipt *prior, const char *source_hex,
    const uint8_t signer_pubkey[32], const char *root_hex,
    const struct vcs_zcode_lane_receipt_v1 *receipt,
    const struct zcode_lane_view_result_v1 *target_view,
    uint32_t view_generation, struct zcode_lane_status *out)
{
    struct db_zcode_lane_receipt row = { .lane = target_lane,
                                        .created_at = now };
    lane_advance_row_fill(target_lane, action, evaluation, prior, source_hex,
                          signer_pubkey, root_hex, &row);
    struct db_zcode_lane_receipt stored;
    if (!node_db_begin_immediate(ndb))
        return ZCL_ERR(-1, "lane-projection-busy");
    struct zcl_result projected = lane_projection_store_and_verify(
        ndb, &row, root_hex, receipt, &stored);
    ZCL_CHECK(lane_projection_finish(ndb, projected, view_generation));
    lane_status_from_row(&stored, target_view, view_generation, out);
    return ZCL_OK;
}

// long-function-ok:promotion-transaction — proof evaluation, prior-chain
// verification, CAS write, and model projection form one fail-closed ritual.
struct zcl_result zcode_lane_advance(
    struct node_db *ndb, const char *workspace, const char *action_id,
    int target_lane, int64_t now, const uint8_t signer_secret[32],
    const uint8_t signer_pubkey[32], struct zcode_lane_status *out)
{
    if (out) memset(out, 0, sizeof(*out));
    if (!lane_advance_inputs_valid(ndb, workspace, action_id, target_lane,
                                   now, signer_secret, signer_pubkey, out))
        return ZCL_ERR(-1, "lane-advance-input-invalid");
    struct zcode_lane_view_result_v1 target_view;
    uint32_t view_generation = 0;
    if (!lane_view_resolve(target_lane, &target_view, &view_generation))
        return ZCL_ERR(-1, "lane-view-mismatch");
    struct db_build_action action;
    if (!db_build_action_find(ndb, action_id, &action) ||
        !action.task_root_sha3[0])
        return ZCL_ERR(-1, "lane-action-not-found");
    struct vcs_zcode_task_v1 task;
    struct vcs_zcode_candidate_v1 candidate;
    struct vcs_zcode_proof_policy_v1 policy;
    ZCL_CHECK(lane_load_context(
        workspace, &action, &task, &candidate, &policy));
    struct zcl_result authority = lane_advance_authority_gate(
        ndb, target_lane, now, signer_pubkey, &task, &candidate);
    if (!authority.ok) return authority;
    char source_hex[65];
    zcl_hex_encode(candidate.candidate_source_root, 32, source_hex);
    struct db_zcode_lane_receipt prior;
    bool have_prior = db_zcode_lane_latest(ndb, source_hex, &prior);
    ZCL_CHECK(lane_advance_time_gate(have_prior, &prior, now));
    if (have_prior && prior.lane >= target_lane)
        return lane_advance_replay(ndb, workspace, target_lane, now, &prior,
            &action, &task, &candidate, &policy, signer_pubkey, &target_view,
            view_generation, out);
    struct zcl_result sequence = lane_advance_sequence_gate(
        target_lane, have_prior, &prior);
    if (!sequence.ok) return sequence;
    if (have_prior)
        ZCL_CHECK(lane_prior_validate(
            workspace, &prior, &task, &candidate, &policy, signer_pubkey));
    struct build_fabric_proof_evaluation evaluation = {0};
    if (target_lane != VCS_ZCODE_LANE_FRONTIER)
        ZCL_CHECK(build_fabric_proof_evaluate(
            ndb, workspace, action_id, now, &evaluation));
    struct vcs_zcode_lane_receipt_v1 receipt = {
        .schema_version = VCS_ZCODE_DEV_VERSION,
        .lane = (uint8_t)target_lane,
        .created_unix = now,
    };
    char root_hex[65];
    struct zcl_result committed = lane_advance_receipt(
        workspace, target_lane, &action, &task, &candidate, &policy,
        &evaluation, &prior, signer_secret, signer_pubkey, &receipt,
        root_hex);
    if (!committed.ok) return committed;
    return lane_advance_project(ndb, target_lane, now, &action, &evaluation,
                                &prior, source_hex, signer_pubkey, root_hex,
                                &receipt, &target_view, view_generation, out);
}

static bool lane_view_frozen_kat(const void *opaque, char *why,
                                 size_t why_sz)
{
    const struct zcode_lane_view_service_v1 *service = opaque;
    struct zcode_lane_view_result_v1 view;
    static const struct {
        uint8_t lane;
        const char *name;
        const char *next_action;
    } cases[] = {
        {ZCODE_LANE_VIEW_GUIDE, "FRONTIER -> CANDIDATE -> PROVEN",
         "zcode package dev lane --input='{\"workspace\":\"<path>\",\"source_root\":\"<64hex>\",\"datadir\":\"/tmp/zclassic23-lane\"}'"},
        {VCS_ZCODE_LANE_FRONTIER, "FRONTIER",
         "zcode accept --input='<action_id and lane CANDIDATE>'"},
        {VCS_ZCODE_LANE_CANDIDATE, "CANDIDATE",
         "zcode work accept --input='{\"work\":\"latest\"}'"},
        {VCS_ZCODE_LANE_PROVEN, "PROVEN", "zcode publish plan"},
    };
    if (!service || !service->render) {
        if (why && why_sz) (void)snprintf(
            why, why_sz, "frozen lane view service shape failed");
        return false;
    }
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        if (!lane_render(service, cases[i].lane, &view) ||
            strcmp(view.lane_name, cases[i].name) != 0 ||
            strcmp(view.next_action, cases[i].next_action) != 0) {
            if (why && why_sz) (void)snprintf(
                why, why_sz, "frozen lane view vector %zu failed", i);
            return false;
        }
    }
    if (service->render(UINT8_MAX, &view)) {
        if (why && why_sz) (void)snprintf(
            why, why_sz, "frozen unknown lane rejection failed");
        return false;
    }
    return true;
}

static const struct zcl_hotswap_service_contract k_lane_view_contract = {
    .service_id = ZCODE_LANE_VIEW_SERVICE_ID,
    .source_tu = "contexts/commons/services/src/zcode_lane_view_service.c",
    .abi_version = ZCL_HOTSWAP_SERVICE_ABI_V1,
    .vtable_size = sizeof(struct zcode_lane_view_service_v1),
    .abi_fingerprint = ZCODE_LANE_VIEW_ABI_FINGERPRINT,
    .schema_fingerprint = ZCODE_LANE_VIEW_SCHEMA_FINGERPRINT,
    .wire_fingerprint = ZCODE_LANE_VIEW_WIRE_FINGERPRINT,
    .kat_fingerprint = ZCODE_LANE_VIEW_KAT_FINGERPRINT,
    .frozen_kat = lane_view_frozen_kat,
};

const struct zcl_hotswap_service_contract *
zcode_lane_view_service_contract(void)
{
    return &k_lane_view_contract;
}
