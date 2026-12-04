/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Manual review and result observation for the resident swarm. */
#include "config/flysync_island.h"
#include "config/state_offer_service.h"
#include "config/state_offer_peer.h"
#include "config/boot_plugin_fetch.h"
#include "config/boot_zcode_swarm.h"
#include "config/boot_zcode_reviewer.h"
#include "config/boot_zcode_swarm_membership.h"
#include "config/boot_zcode_swarm_receipt.h"
#include "config/boot_zcode_dht.h"
#include "config/boot_internal.h"
#include "config/boot_fleet_board.h"
#include "config/boot_mesh_status.h"
#include "config/boot_mesh_game.h"
#include "config/boot_mesh_terminal.h"
#include "config/boot_fleet_ledger.h"
#include "config/mesh_stream.h"
#include "config/mesh_tunnel.h"
#include "config/runtime.h"
#include "config/boot_zcode_async_proof.h"
#include "config/boot_zcode_work_perf.h"
#include "config/boot_zcode_work_progress.h"
#include "base/hex.h"
#include "base/safe_alloc.h"
#include "codec/cursor.h"
#include "vcs/package_reward.h"
#include "vcs/package_service.h"
#include "vcs/package_store.h"
#include "vcs/package_swarm_node.h"
#include "vcs/build_action.h"
#include "vcs/build_artifact_manifest.h"
#include "vcs/zcode_action_input.h"
#include "vcs/zcode_work_node.h"
#include "vcs/zcode_work_context.h"
#include "vcs/zcode_work_review_output.h"
#include "vcs/vcs_object.h"
#include "vcs/vcs.h"
#include "vcs/zcode_write_scope.h"
#include "crypto/sha3.h"
#include "json/json.h"
#include "models/build_proof_event.h"
#include "event/event.h"
#include "net/fast_sync.h"
#include "net/net.h"
#include "net/peer_identity.h"
#include "net/peer_scoring.h"
#include "support/log_throttle.h"
#include "platform/time_compat.h"
#include "platform/temp_directory.h"
#include "platform/private_directory.h"
#include "util/log_macros.h"
#include "util/supervisor.h"
#include "util/sync.h"
#include "util/util.h"
#include "services/build_fabric_worker.h"
#include "services/build_fabric_service.h"
#include "services/build_fabric_cache.h"
#include "supervisors/domains.h"
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "boot_zcode_swarm_internal.h"
bool boot_zcode_reviewer_json_root(struct json_value *object, const char *key,
                                    const uint8_t root[32])
{
    char hex[65];
    zcl_hex_encode(root, 32, hex);
    return json_push_kv_str(object, key, hex);
}

static bool boot_review_json_facts(struct json_value *object,
    const struct build_fabric_review_summary *summary)
{
    struct json_value list;
    json_init(&list); json_set_array(&list);
    bool ok = true;
    for (size_t i = 0; ok && i < summary->count; i++) {
        struct json_value row;
        json_init(&row); json_set_object(&row);
        ok = boot_zcode_reviewer_json_root(&row, "receipt_root",
                                    summary->facts[i].receipt_root) &&
             boot_zcode_reviewer_json_root(&row, "signer_pubkey",
                                    summary->facts[i].signer_pubkey) &&
             boot_zcode_reviewer_json_root(&row, "output_root",
                                    summary->facts[i].output_root) &&
             json_push_kv_bool(&row, "declared_package_tests_passed",
                               summary->facts[i].package_test_passed) &&
             json_push_kv_int(&row, "work_kind", summary->facts[i].work_kind) &&
             json_push_kv_int(&row, "status", summary->facts[i].status) &&
             json_push_back(&list, &row);
        json_free(&row);
    }
    ok = ok && json_push_kv(object, "signed_receipts", &list);
    json_free(&list);
    return ok;
}

static bool boot_review_json_scope(struct json_value *object,
                                   const struct vcs_zcode_write_scope_v1 *scope)
{
    struct json_value list;
    json_init(&list); json_set_array(&list);
    bool ok = true;
    for (size_t i = 0; ok && i < scope->count; i++) {
        struct json_value item;
        json_init(&item); json_set_str(&item, scope->paths[i]);
        ok = json_get_str(&item) != NULL && json_push_back(&list, &item);
        json_free(&item);
    }
    ok = ok && json_push_kv(object, "write_scope", &list);
    json_free(&list);
    return ok;
}

static bool boot_review_evidence_json(struct json_value *json,
    const struct vcs_zcode_work_request_v1 *request,
    const struct vcs_zcode_work_context_v1 *context,
    const struct build_fabric_review_summary *summary,
    const struct vcs_zcode_write_scope_v1 *scope)
{
    return json_push_kv_str(json, "schema", "zcl.review_evidence.v1") &&
        boot_zcode_reviewer_json_root(json, "task_root", request->task_root) &&
        boot_zcode_reviewer_json_root(json, "candidate_root", request->candidate_root) &&
        boot_zcode_reviewer_json_root(json, "candidate_source_root",
                              context->candidate.candidate_source_root) &&
        boot_zcode_reviewer_json_root(json, "context_root", request->context_root) &&
        boot_zcode_reviewer_json_root(json, "proof_policy_root", request->proof_policy_root) &&
        boot_zcode_reviewer_json_root(json, "base_action_root", context->review_context + 16) &&
        boot_zcode_reviewer_json_root(json, "proof_set_root", context->review_context + 48) &&
        json_push_kv_str(json, "goal", summary->goal) &&
        json_push_kv_str(json, "interpretation",
            "Signed observations were verified; reviewer-local trust is unknown.") &&
        boot_review_json_scope(json, scope) &&
        boot_review_json_facts(json, summary);
}

static bool boot_review_write_evidence(const char *path,
    const struct vcs_zcode_work_request_v1 *request,
    const struct vcs_zcode_work_context_v1 *context,
    const struct build_fabric_review_summary *summary, uint8_t digest[32])
{
    struct vcs_zcode_write_scope_v1 scope;
    if (!vcs_zcode_write_scope_load(zcode_swarm_workspace,
        context->task.write_scope_root, true, &scope)) return false;
    struct json_value json;
    json_init(&json); json_set_object(&json);
    bool ok = boot_review_evidence_json(&json, request, context, summary, &scope);
    size_t len = ok ? json_write(&json, NULL, 0) : 0;
    char *wire = len > 0 && len <= 65536u ? zcl_malloc(len + 1u, "review_evidence") : NULL;
    if (!wire || json_write(&json, wire, len + 1u) != len) ok = false;
    json_free(&json);
    if (ok) sha3_256((const uint8_t *)wire, len, digest);
    FILE *file = ok ? fopen(path, "wx") : NULL;
    if (!file) ok = false;
    if (file) {
        ok = fwrite(wire, 1, len, file) == len;
        ok = fclose(file) == 0 && ok;
    }
    free(wire);
    return ok;
}

static bool boot_review_materialize(
    struct boot_review_slot *slot, const struct vcs_zcode_work_request_v1 *request,
    const struct vcs_zcode_work_context_v1 *context,
    const struct build_fabric_review_summary *summary)
{
    int source_len = snprintf(slot->view.source_path, sizeof(slot->view.source_path),
                              "%s/source", slot->scratch_root);
    int evidence_len = snprintf(slot->view.evidence_path, sizeof(slot->view.evidence_path),
                                "%s/evidence.json", slot->scratch_root);
    if (source_len <= 0 || (size_t)source_len >= sizeof(slot->view.source_path) ||
        evidence_len <= 0 || (size_t)evidence_len >= sizeof(slot->view.evidence_path) ||
        !platform_private_directory_ensure(slot->view.source_path) ||
        vcs_tree_materialize_readonly_disposable(zcode_swarm_workspace,
            context->candidate.candidate_source_root, slot->view.source_path,
            context->task.max_context_bytes, 0) != VCS_OK ||
        !boot_review_write_evidence(slot->view.evidence_path, request, context,
                                    summary, slot->evidence_sha3))
        return false;
    return true;
}

/* Called with the swarm lock held, after context and closure verification. */
bool boot_review_assign(uint64_t peer,
    const struct vcs_zcode_work_request_v1 *request,
    const struct vcs_zcode_work_context_v1 *context,
    const struct build_fabric_review_summary *summary, int64_t now)
{
    if (zcode_swarm_review_slot.status != BOOT_REVIEW_WAITING ||
        now >= zcode_swarm_review_slot.open_deadline || now >= request->deadline_unix ||
        !zcode_swarm_key_ready || memcmp(zcode_swarm_pubkey, context->candidate.author_pubkey, 32) == 0 ||
        request->max_output_bytes <= VCS_ZCODE_REVIEW_WIRE_BYTES)
        return false;
    struct boot_review_slot slot = {0};
    slot.status = BOOT_REVIEW_ASSIGNED;
    slot.request = *request;
    slot.task = context->task;
    slot.candidate = context->candidate;
    slot.peer = peer;
    slot.open_deadline = zcode_swarm_review_slot.open_deadline;
    slot.assigned_at = now;
    slot.view.deadline_unix = request->deadline_unix < slot.open_deadline
        ? request->deadline_unix : slot.open_deadline;
    if (!vcs_zcode_work_review_request_root(request, slot.view.request_root) ||
        !platform_temp_directory_create("z23-review", slot.scratch_root,
                                        sizeof(slot.scratch_root)))
        return false;
    if (!boot_review_materialize(&slot, request, context, summary))
        return false;
    memcpy(slot.view.task_root, request->task_root, 32);
    memcpy(slot.view.candidate_root, request->candidate_root, 32);
    memcpy(slot.view.proof_set_root, context->review_context + 48, 32);
    memcpy(slot.view.context_root, request->context_root, 32);
    zcode_swarm_review_slot = slot;
    return true;
}

/* A REVIEW request is only offered to a manually opened reviewer after every
 * supplied proof fact has been checked against its signed context. */
bool boot_zcode_work_review_context_valid(
    const struct vcs_zcode_work_context_v1 *context, int64_t now,
    struct build_fabric_review_summary *summary)
{
    if (!context->review_context ||
        context->review_context_len < VCS_ZCODE_WORK_REVIEW_HEADER_BYTES)
        return false;
    struct zcl_codec_reader reader;
    uint64_t sequence = 0;
    zcl_codec_reader_init(&reader, context->review_context + 8, 8);
    return zcl_codec_read_u64le(&reader, &sequence) &&
        zcl_codec_reader_finish(&reader) &&
        build_fabric_review_closure_inspect(zcode_swarm_workspace, context,
            context->review_context + 16, context->review_context + 48,
            sequence, now, summary).ok;
}

/* A retained locator is transport data; only current root advertisers are
 * used to resume a bounded fetch after a connection or process restart. */
static void boot_review_recovery_fetch(const uint8_t root[32], uint64_t limit,
                                       int64_t now)
{
    struct vcs_swarm_engine *engine = vcs_swarm_engine_global();
    if (!engine || now <= 0) return;
    struct vcs_swarm_peer_info peers[16]; uint64_t ids[16];
    size_t count = vcs_swarm_engine_peers_for(engine, root, peers, 16);
    for (size_t i = 0; i < count; i++) ids[i] = peers[i].peer;
    if (!count) return;
    enum vcs_swarm_fetch_result result = vcs_swarm_engine_fetch_from_bounded(
        engine, root, now / 86400, (uint64_t)now, ids, count, limit);
    if (result == VCS_SWARM_FETCH_OK || result == VCS_SWARM_FETCH_ALREADY_COMPLETE)
        vcs_swarm_engine_schedule_ready(engine, now / 86400, (uint64_t)now);
}

static bool boot_review_recovery_available(struct vcs_package_store *store,
    const uint8_t root[32], uint64_t limit, int64_t now)
{
    struct vcs_package_store_status status;
    if (vcs_package_store_package_status(store, root, &status) && status.complete)
        return true;
    boot_review_recovery_fetch(root, limit, now);
    return false;
}

static bool boot_review_recovery_import(struct node_db *ndb, uint64_t peer,
    int64_t observed_at, const struct vcs_zcode_work_request_v1 *request,
    const struct vcs_zcode_work_admission_v1 *admission,
    const struct vcs_zcode_work_review_result_v1 *result, int64_t now)
{
    struct vcs_package_store *store = vcs_package_store_global();
    char action_id[65]; struct db_build_proof_event event;
    zcl_hex_encode(request->action_root, 32, action_id);
    if (!store || !db_build_proof_event_latest(ndb, action_id, &event) ||
        event.peer_id != peer || event.request_id != request->request_id ||
        !boot_review_recovery_on_time(request, admission, result, observed_at,
                                      event.deadline_at))
        return false;
    uint64_t limit = request->max_output_bytes + 32u;
    if (limit > VCS_PACKAGE_STORE_MAX_PACKAGE_BYTES) limit = VCS_PACKAGE_STORE_MAX_PACKAGE_BYTES;
    if (!boot_review_recovery_available(store, request->context_root,
            VCS_PACKAGE_STORE_MAX_PACKAGE_BYTES, now) ||
        !boot_review_recovery_available(store, result->carrier_root, limit, now))
        return false;
    char workspace[4096], receipt_id[65]; uint8_t proof[32];
    struct vcs_zcode_work_context_v1 context;
    if (!boot_zcode_async_review_binding(ndb, request, now, workspace, proof) ||
        vcs_zcode_work_context_get(store, request->context_root, now, &context) !=
            VCS_ZCODE_WORK_CONTEXT_OK) return false;
    bool valid = vcs_zcode_work_review_output_import(store, workspace, request,
        result, &context.task, &context.candidate, admission->worker_signer, proof, now);
    vcs_zcode_work_context_free(&context);
    return valid && boot_zcode_work_review_result_observe_recovered(
        ndb, peer, request, admission, result, observed_at, workspace, now, receipt_id);
}

/* Durable records stay inert until their exact original binding and carrier
 * verify. Missing providers, stale authority and expired observations remain
 * retained rather than being silently discarded. */
static void boot_review_recovery_drain(struct node_db *ndb, int64_t now)
{
    for (;;) {
        uint64_t peer = 0, drained_peer = 0;
        struct vcs_zcode_work_request_v1 request;
        struct vcs_zcode_work_admission_v1 admission;
        struct vcs_zcode_work_review_result_v1 result, drained;
        if (!vcs_zcode_work_node_peek_review_result(zcode_swarm_work, &peer, &result)) return;
        if (!vcs_zcode_work_node_request_admission(zcode_swarm_work, peer,
                result.result.request_id, &request, &admission) ||
            boot_review_recovery_store(ndb, peer, now, &request, &admission, &result) < 0)
            return;
        if (!vcs_zcode_work_node_next_review_result(zcode_swarm_work, &drained_peer, &drained) ||
            drained_peer != peer ||
            !vcs_zcode_work_same_result(&result.result, &drained.result) ||
            memcmp(result.signature, drained.signature, 64) != 0) {
            LOG_ERROR("net.zcode_swarm", "durable review queue changed during dequeue");
            return;
        }
    }
}

static bool boot_review_terminal_tick(struct node_db *ndb, unsigned i, bool *warned)
{
    if (boot_review_recovery_reconcile(ndb, i)) return true;
    int archived = boot_review_recovery_archive_terminal(ndb, i);
    if (archived < 0 && !*warned) {
        LOG_WARN("net.zcode_swarm", "Saved review %u has been kept because "
                 "its final status could not be checked or archived; "
                 "check database access and free disk space", i);
        *warned = true;
    }
    return archived != 0;
}

static void boot_zcode_work_review_pending_tick(struct node_db *ndb, int64_t now)
{
    static bool warned[VCS_ZCODE_WORK_NODE_MAX_RESULTS];
    for (unsigned i = 0; i < VCS_ZCODE_WORK_NODE_MAX_RESULTS; i++) {
        uint64_t peer = 0; int64_t observed_at = 0;
        struct vcs_zcode_work_request_v1 request;
        struct vcs_zcode_work_admission_v1 admission;
        struct vcs_zcode_work_review_result_v1 result;
        int loaded = boot_review_recovery_load(ndb, i, &peer, &observed_at,
                                                &request, &admission, &result);
        if (loaded == 1 && boot_review_terminal_tick(ndb, i, &warned[i])) continue;
        if (loaded < 0 && !warned[i]) {
            LOG_WARN("net.zcode_swarm", "retained review record %u is corrupt or unreadable", i);
            warned[i] = true;
        }
        if (loaded == 1 && !boot_review_recovery_on_time(&request, &admission,
                &result, observed_at, request.deadline_unix) && !warned[i]) {
            LOG_WARN("net.zcode_swarm", "retained review record %u was not observed within its lease", i);
            warned[i] = true;
        }
        if (loaded == 1 && boot_review_recovery_import(ndb, peer, observed_at,
                &request, &admission, &result, now) &&
            !boot_review_recovery_clear(ndb, i))
            LOG_ERROR("net.zcode_swarm", "observed review record could not be cleared");
    }
    boot_review_recovery_drain(ndb, now);
}

static bool boot_zcode_work_observe_one(struct node_db *ndb, int64_t now)
{
    uint64_t peer = 0;
    struct vcs_zcode_work_result_v1 result;
    if (!vcs_zcode_work_node_peek_result(zcode_swarm_work, &peer, &result)) return false;
    struct vcs_zcode_work_request_v1 request;
    if (!vcs_zcode_work_node_outbound_request(
            zcode_swarm_work, peer, result.request_id, &request)) {
        LOG_ERROR("net.zcode_swarm", "verified result lost its request");
        return false;
    }
    if (request.work_kind == VCS_ZCODE_WORK_REVIEW) {
        uint64_t ignored_peer = 0;
        struct vcs_zcode_work_result_v1 ignored;
        LOG_WARN("net.zcode_swarm", "legacy review result lacks signed carrier");
        if (!vcs_zcode_work_node_next_result(zcode_swarm_work, &ignored_peer, &ignored) ||
            ignored_peer != peer || ignored.request_id != result.request_id)
            return false;
        return true;
    }
    char receipt_id[65];
    if (!boot_zcode_work_result_observe(
            ndb, peer, &request, &result, zcode_swarm_workspace, now,
            receipt_id)) {
        LOG_WARN("net.zcode_swarm",
                 "result %llu was not durably lifecycle-bound",
                 (unsigned long long)result.request_id);
        return false;
    }
    uint64_t drained_peer = 0;
    struct vcs_zcode_work_result_v1 drained;
    if (!vcs_zcode_work_node_next_result(
            zcode_swarm_work, &drained_peer, &drained) || drained_peer != peer ||
        drained.request_id != result.request_id) {
        LOG_ERROR("net.zcode_swarm", "work result FIFO changed");
        return false;
    }
    char task_id[65], candidate_id[65], action_id[65];
    zcl_hex_encode(request.task_root, 32, task_id);
    zcl_hex_encode(request.candidate_root, 32, candidate_id);
    zcl_hex_encode(request.action_root, 32, action_id);
    /* The receipt and proof event are durable here; this is still an
     * untrusted remote observation, not receiver proof acceptance. Count
     * distinct durable bindings, since a crash can repeat this log. */
    LOG_INFO("zcode.proof_perf",
             "schema=zcl.async_proof_perf.v1 "
             "stage=requester_result_lifecycle_bound "
             "task=%s candidate=%s action=%s request_id=%llu "
             "peer=%llu receipt_root=%s at_unix_us=%lld",
             task_id, candidate_id, action_id,
             (unsigned long long)request.request_id,
             (unsigned long long)peer, receipt_id,
             (long long)platform_time_realtime_us());
    return true;
}

void boot_zcode_work_observe_results(int64_t now)
{
    struct node_db *ndb = app_runtime_node_db();
    if (!zcode_swarm_work || !ndb || !ndb->open || !boot_zcode_work_workspace())
        return;
    boot_zcode_work_progress_observe(zcode_swarm_work, now);
    size_t rotations = vcs_zcode_work_node_result_count(zcode_swarm_work);
    for (;;) {
        boot_zcode_work_review_pending_tick(ndb, now);
        uint64_t review_peer = 0;
        struct vcs_zcode_work_review_result_v1 review;
        if (vcs_zcode_work_node_peek_review_result(zcode_swarm_work, &review_peer, &review)) {
            if (rotations == 0) break;
            rotations--;
            if (vcs_zcode_work_node_defer_review_result(zcode_swarm_work, review_peer,
                    &review) != VCS_ZCODE_WORK_REVIEW_DEFER_MOVED) break;
            continue;
        }
        if (!boot_zcode_work_observe_one(ndb, now)) break;
    }
}
/* The manual lease is process-local and never survives node restart. */
static void boot_review_expire(int64_t now)
{
    if (zcode_swarm_review_slot.status == BOOT_REVIEW_WAITING &&
        now >= zcode_swarm_review_slot.open_deadline) {
        zcode_swarm_review_slot.status = BOOT_REVIEW_STALE;
        return;
    }
    if (zcode_swarm_review_slot.status != BOOT_REVIEW_ASSIGNED) return;
    struct vcs_zcode_work_request_v1 current;
    uint8_t root[32];
    bool cancelled = false;
    if (now >= zcode_swarm_review_slot.view.deadline_unix || !zcode_swarm_work ||
        !vcs_zcode_work_node_inbound_request(zcode_swarm_work, zcode_swarm_review_slot.peer,
            zcode_swarm_review_slot.request.request_id, &current, &cancelled) || cancelled ||
        !vcs_zcode_work_node_action_ready(zcode_swarm_work, zcode_swarm_review_slot.peer,
            zcode_swarm_review_slot.request.request_id, now, NULL) ||
        !vcs_zcode_work_review_request_root(&current, root) ||
        memcmp(root, zcode_swarm_review_slot.view.request_root, 32) != 0)
        zcode_swarm_review_slot.status = BOOT_REVIEW_STALE;
}

static bool boot_review_inputs_current(void)
{
    uint8_t tree[32], digest[32];
    if (!vcs_object_store_init(zcode_swarm_review_slot.scratch_root) ||
        vcs_tree_capture_into(zcode_swarm_review_slot.view.source_path,
                              zcode_swarm_review_slot.scratch_root, tree) != VCS_OK ||
        memcmp(tree, zcode_swarm_review_slot.candidate.candidate_source_root, 32) != 0)
        return false;
    FILE *file = fopen(zcode_swarm_review_slot.view.evidence_path, "rb");
    if (!file) return false;
    uint8_t *wire = zcl_malloc(65537u, "review_evidence_verify");
    if (!wire) { fclose(file); return false; }
    size_t len = fread(wire, 1, 65537u, file);
    bool ok = !ferror(file) && len > 0 && len <= 65536u;
    ok = fclose(file) == 0 && ok;
    if (ok) {
        sha3_256(wire, len, digest);
        ok = memcmp(digest, zcode_swarm_review_slot.evidence_sha3, 32) == 0;
    }
    free(wire);
    return ok;
}

enum boot_review_status boot_zcode_reviewer_open(struct boot_review_view *out)
{
    if (!out) return BOOT_REVIEW_REFUSED;
    memset(out, 0, sizeof(*out));
    boot_zcode_swarm_lock();
    if (!zcode_swarm_work || !zcode_swarm_svc || !zcode_swarm_svc->app_ctx || !zcode_swarm_svc->app_ctx->build_worker) {
        zcl_mutex_unlock(&zcode_swarm_lock_state);
        return BOOT_REVIEW_OFFLINE;
    }
    int64_t now = platform_time_wall_unix();
    if (now <= 0 || now > INT64_MAX - 600) {
        zcl_mutex_unlock(&zcode_swarm_lock_state);
        return BOOT_REVIEW_REFUSED;
    }
    boot_review_expire(now);
    if (zcode_swarm_review_slot.status != BOOT_REVIEW_WAITING &&
        zcode_swarm_review_slot.status != BOOT_REVIEW_ASSIGNED) {
        memset(&zcode_swarm_review_slot, 0, sizeof(zcode_swarm_review_slot));
        zcode_swarm_review_slot.status = BOOT_REVIEW_WAITING;
        zcode_swarm_review_slot.open_deadline = now + 600;
        zcode_swarm_review_slot.view.deadline_unix = zcode_swarm_review_slot.open_deadline;
        if (!boot_zcode_work_refresh(zcode_swarm_svc, now))
            zcode_swarm_review_slot.status = BOOT_REVIEW_REFUSED;
    }
    enum boot_review_status status = zcode_swarm_review_slot.status;
    *out = zcode_swarm_review_slot.view;
    zcl_mutex_unlock(&zcode_swarm_lock_state);
    return status;
}

enum boot_review_status boot_zcode_reviewer_show(struct boot_review_view *out)
{
    if (!out) return BOOT_REVIEW_REFUSED;
    memset(out, 0, sizeof(*out));
    boot_zcode_swarm_lock();
    if (!zcode_swarm_work || !zcode_swarm_svc) {
        zcl_mutex_unlock(&zcode_swarm_lock_state);
        return BOOT_REVIEW_OFFLINE;
    }
    boot_review_expire(platform_time_wall_unix());
    enum boot_review_status status = zcode_swarm_review_slot.status == BOOT_REVIEW_OFFLINE
        ? BOOT_REVIEW_IDLE : zcode_swarm_review_slot.status;
    *out = zcode_swarm_review_slot.view;
    zcl_mutex_unlock(&zcode_swarm_lock_state);
    return status;
}

static bool boot_review_expected_matches(const struct boot_review_view *expected)
{
    return memcmp(expected->request_root, zcode_swarm_review_slot.view.request_root, 32) == 0 &&
        memcmp(expected->candidate_root, zcode_swarm_review_slot.view.candidate_root, 32) == 0 &&
        memcmp(expected->proof_set_root, zcode_swarm_review_slot.view.proof_set_root, 32) == 0;
}

static bool boot_review_receipt(struct vcs_zcode_work_review_result_v1 *result,
                                const uint8_t review_root[32], int64_t now)
{
    struct vcs_zcode_work_result_v1 *work = &result->result;
    const struct vcs_zcode_work_request_v1 *request = &zcode_swarm_review_slot.request;
    work->request_id = request->request_id;
    memcpy(work->task_root, request->task_root, 32);
    memcpy(work->candidate_root, request->candidate_root, 32);
    memcpy(work->action_root, request->action_root, 32);
    memcpy(work->output_root, review_root, 32);
    struct vcs_zcode_work_receipt_v1 *receipt = &work->receipt;
    receipt->schema_version = VCS_ZCODE_DEV_VERSION;
    memcpy(receipt->task_root, request->task_root, 32);
    memcpy(receipt->candidate_root, request->candidate_root, 32);
    memcpy(receipt->action_root, request->action_root, 32);
    memcpy(receipt->input_root, request->input_root, 32);
    memcpy(receipt->output_root, review_root, 32);
    memcpy(receipt->proof_policy_root, request->proof_policy_root, 32);
    memcpy(receipt->toolchain_capsule_root, request->toolchain_capsule_root, 32);
    memcpy(receipt->evidence_root, zcode_swarm_review_slot.view.proof_set_root, 32);
    struct vcs_zcode_work_request_v1 admitted_request;
    struct vcs_zcode_work_admission_v1 admission;
    uint8_t admitted_root[32];
    if (!vcs_zcode_work_node_review_admission(zcode_swarm_work, zcode_swarm_review_slot.peer,
            request->request_id, now, &admitted_request, &admission) ||
        !vcs_zcode_work_review_request_root(&admitted_request, admitted_root) ||
        memcmp(admitted_root, zcode_swarm_review_slot.view.request_root, 32) != 0 ||
        !vcs_zcode_work_review_lease_id(&admitted_request, &admission,
            zcode_swarm_pubkey, receipt->lease_id)) return false;
    static const char confinement[] =
        "zcode-review:manual;source=verified;accept=0;publish=0";
    sha3_256((const uint8_t *)confinement, sizeof(confinement),
             receipt->confinement_root);
    receipt->work_kind = VCS_ZCODE_WORK_REVIEW;
    receipt->status = VCS_ZCODE_WORK_PASS;
    receipt->started_unix = zcode_swarm_review_slot.assigned_at;
    receipt->finished_unix = now;
    return vcs_zcode_work_receipt_seal(receipt, zcode_swarm_secret, zcode_swarm_pubkey) ==
        VCS_ZCODE_DEV_OK;
}

static bool boot_review_prepare(uint8_t verdict, const uint8_t *findings,
    size_t findings_len, int64_t now,
    struct vcs_zcode_work_review_result_v1 *result)
{
    struct vcs_zcode_review_v1 review = {
        .schema_version = VCS_ZCODE_DEV_VERSION,
        .verdict = verdict,
        .sequence = 1,
        .created_unix = now,
    };
    memcpy(review.task_root, zcode_swarm_review_slot.request.task_root, 32);
    memcpy(review.candidate_root, zcode_swarm_review_slot.request.candidate_root, 32);
    memcpy(review.proof_policy_root, zcode_swarm_review_slot.request.proof_policy_root, 32);
    memcpy(review.proof_set_root, zcode_swarm_review_slot.view.proof_set_root, 32);
    memcpy(review.reviewer_pubkey, zcode_swarm_pubkey, 32);
    sha3_256(findings, findings_len, review.findings_root);
    uint8_t review_root[32];
    struct vcs_package_store *store = vcs_package_store_global();
    return store && vcs_zcode_review_validate_for_candidate(&zcode_swarm_review_slot.task,
            &zcode_swarm_review_slot.candidate, &review, now) == VCS_ZCODE_DEV_OK &&
        vcs_zcode_review_root(&review, review_root) == VCS_ZCODE_DEV_OK &&
        vcs_zcode_work_review_output_put(store, zcode_swarm_review_slot.request.action_root,
            &review, findings, findings_len, result->carrier_root) &&
        boot_review_receipt(result, review_root, now) &&
        vcs_zcode_work_review_result_seal(&zcode_swarm_review_slot.request, result,
                                          zcode_swarm_secret, zcode_swarm_pubkey);
}

static void boot_review_publish(uint8_t verdict, const uint8_t *findings,
    size_t findings_len, int64_t now)
{
    struct vcs_zcode_work_review_result_v1 result = {0};
    uint8_t receipt_root[32];
    bool prepared = boot_review_prepare(verdict, findings, findings_len, now, &result) &&
        vcs_zcode_work_receipt_id(&result.result.receipt, receipt_root) == VCS_ZCODE_DEV_OK;
    int64_t publish_now = platform_time_wall_unix();
    boot_review_expire(publish_now);
    size_t queued = 0;
    bool published = prepared && zcode_swarm_review_slot.status == BOOT_REVIEW_ASSIGNED &&
        vcs_zcode_work_node_publish_review_result(zcode_swarm_work, zcode_swarm_review_slot.peer,
            &result, publish_now, &queued) == VCS_ZCODE_WORK_NODE_OK && queued > 0;
    if (published) {
        memcpy(zcode_swarm_review_slot.view.receipt_root, receipt_root, 32);
        zcode_swarm_review_slot.submitted_verdict = verdict;
        sha3_256(findings, findings_len, zcode_swarm_review_slot.submitted_findings_root);
        zcode_swarm_review_slot.status = BOOT_REVIEW_SUBMITTED;
        (void)boot_zcode_work_refresh(zcode_swarm_svc, publish_now);
    } else if (zcode_swarm_review_slot.status == BOOT_REVIEW_ASSIGNED) {
        zcode_swarm_review_slot.status = BOOT_REVIEW_REFUSED;
    }
}

static bool boot_review_submitted_matches(uint8_t verdict,
    const uint8_t *findings, size_t findings_len)
{
    uint8_t findings_root[32];
    sha3_256(findings, findings_len, findings_root);
    return verdict == zcode_swarm_review_slot.submitted_verdict &&
        memcmp(findings_root, zcode_swarm_review_slot.submitted_findings_root, 32) == 0;
}

static bool boot_review_complete_args_valid(
    const struct boot_review_view *expected, uint8_t verdict,
    const uint8_t *findings, size_t findings_len, const struct boot_review_view *out)
{
    return !(!expected || !out || !findings || findings_len == 0 || findings_len > 4096u ||
        verdict < VCS_ZCODE_REVIEW_APPROVE || verdict > VCS_ZCODE_REVIEW_REJECT);
}

enum boot_review_status boot_zcode_reviewer_complete(
    const struct boot_review_view *expected, uint8_t verdict,
    const uint8_t *findings, size_t findings_len, struct boot_review_view *out)
{
    if (!boot_review_complete_args_valid(expected, verdict, findings, findings_len, out))
        return BOOT_REVIEW_REFUSED;
    memset(out, 0, sizeof(*out));
    boot_zcode_swarm_lock();
    if (!zcode_swarm_work || !zcode_swarm_svc) {
        zcl_mutex_unlock(&zcode_swarm_lock_state);
        return BOOT_REVIEW_OFFLINE;
    }
    int64_t now = platform_time_wall_unix();
    boot_review_expire(now);
    if (!boot_review_expected_matches(expected)) {
        zcl_mutex_unlock(&zcode_swarm_lock_state);
        return BOOT_REVIEW_REFUSED;
    }
    if (zcode_swarm_review_slot.status == BOOT_REVIEW_SUBMITTED) {
        if (!boot_review_submitted_matches(verdict, findings, findings_len)) {
            zcl_mutex_unlock(&zcode_swarm_lock_state);
            return BOOT_REVIEW_REFUSED;
        }
        *out = zcode_swarm_review_slot.view;
        zcl_mutex_unlock(&zcode_swarm_lock_state);
        return BOOT_REVIEW_SUBMITTED;
    }
    if (zcode_swarm_review_slot.status != BOOT_REVIEW_ASSIGNED) {
        enum boot_review_status status = zcode_swarm_review_slot.status;
        *out = zcode_swarm_review_slot.view;
        zcl_mutex_unlock(&zcode_swarm_lock_state);
        return status;
    }
    if (findings_len > zcode_swarm_review_slot.request.max_output_bytes - VCS_ZCODE_REVIEW_WIRE_BYTES) {
        *out = zcode_swarm_review_slot.view;
        zcl_mutex_unlock(&zcode_swarm_lock_state);
        return BOOT_REVIEW_REFUSED;
    }
    if (!boot_review_inputs_current()) {
        zcode_swarm_review_slot.status = BOOT_REVIEW_STALE;
        *out = zcode_swarm_review_slot.view;
        zcl_mutex_unlock(&zcode_swarm_lock_state);
        return BOOT_REVIEW_STALE;
    }
    now = platform_time_wall_unix();
    boot_review_expire(now);
    if (zcode_swarm_review_slot.status != BOOT_REVIEW_ASSIGNED) {
        *out = zcode_swarm_review_slot.view;
        zcl_mutex_unlock(&zcode_swarm_lock_state);
        return BOOT_REVIEW_STALE;
    }
    boot_review_publish(verdict, findings, findings_len, now);
    enum boot_review_status status = zcode_swarm_review_slot.status;
    *out = zcode_swarm_review_slot.view;
    zcl_mutex_unlock(&zcode_swarm_lock_state);
    return status;
}
