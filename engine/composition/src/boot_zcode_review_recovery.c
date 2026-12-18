/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Durable pending signed review results in the existing node state. */
#include "config/boot_zcode_reviewer.h"
#include "codec/cursor.h"
#include "models/database.h"
#include "models/build_fabric.h"
#include "models/build_proof_event.h"
#include "services/build_fabric_service.h"
#include "base/hex.h"
#include "crypto/sha3.h"
#include "vcs/build_action.h"
#include "vcs/vcs_object.h"
#include "util/sync.h"
#include "util/log_macros.h"
#include "vcs/zcode_work_node.h"
#include "vcs/zcode_work_swarm.h"
#include "boot_zcode_swarm_internal.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define REVIEW_RECOVERY_MAX (32u + 3u * VCS_ZCODE_WORK_SWARM_MAX_WIRE_BYTES)

static bool review_recovery_key(unsigned slot, char key[48])
{
    int n = snprintf(key, 48, "zcode.review.pending.v1.%02u", slot);
    return slot < VCS_ZCODE_WORK_NODE_MAX_RESULTS && n > 0 && n < 48;
}

static bool review_recovery_bound(const struct vcs_zcode_work_request_v1 *request,
    const struct vcs_zcode_work_admission_v1 *admission,
    const struct vcs_zcode_work_review_result_v1 *result)
{
    uint8_t lease[32];
    return vcs_zcode_work_request_verify(request) &&
        vcs_zcode_work_review_lease_id(request, admission,
            admission->worker_signer, lease) &&
        memcmp(lease, result->result.receipt.lease_id, 32) == 0 &&
        vcs_zcode_work_review_result_verify(request, result,
                                             admission->worker_signer);
}

static bool review_recovery_frame(struct zcl_codec_writer *writer,
                                  const struct vcs_zcode_work_swarm_message *message)
{
    uint8_t wire[VCS_ZCODE_WORK_SWARM_MAX_WIRE_BYTES]; size_t len = 0;
    return vcs_zcode_work_swarm_serialize(message, wire, sizeof(wire), &len) &&
        len <= UINT16_MAX && zcl_codec_write_u16le(writer, (uint16_t)len) &&
        zcl_codec_write_bytes(writer, wire, len);
}

static bool review_recovery_encode(uint64_t peer, int64_t observed_at,
    const struct vcs_zcode_work_request_v1 *request,
    const struct vcs_zcode_work_admission_v1 *admission,
    const struct vcs_zcode_work_review_result_v1 *result,
    uint8_t wire[REVIEW_RECOVERY_MAX], size_t *len)
{
    if (!peer || observed_at <= 0 || !review_recovery_bound(request, admission, result)) return false;
    struct zcl_codec_writer writer;
    zcl_codec_writer_init(&writer, wire, REVIEW_RECOVERY_MAX);
    struct vcs_zcode_work_swarm_message q = {
        .type = VCS_ZCODE_WORK_SWARM_REQUEST, .body.request = *request,
    }, a = {
        .type = VCS_ZCODE_WORK_SWARM_ADMISSION, .body.admission = *admission,
    }, r = {
        .type = VCS_ZCODE_WORK_SWARM_REVIEW_RESULT, .body.review_result = *result,
    };
    return zcl_codec_write_bytes(&writer, "ZCRPEND1", 8) &&
        zcl_codec_write_u64le(&writer, peer) &&
        zcl_codec_write_i64le(&writer, observed_at) && review_recovery_frame(&writer, &q) &&
        review_recovery_frame(&writer, &a) && review_recovery_frame(&writer, &r) &&
        zcl_codec_writer_finish(&writer, len);
}

static bool review_recovery_read_frame(struct zcl_codec_reader *reader,
                                       uint8_t type,
                                       struct vcs_zcode_work_swarm_message *message)
{
    uint16_t len = 0;
    if (!zcl_codec_read_u16le(reader, &len) || !len ||
        len > VCS_ZCODE_WORK_SWARM_MAX_WIRE_BYTES) return false;
    const uint8_t *frame = zcl_codec_take(reader, len);
    return frame && vcs_zcode_work_swarm_parse(frame, len, message) &&
        message->type == type;
}

static bool review_recovery_decode(const uint8_t *wire, size_t len,
    uint64_t *peer, int64_t *observed_at, struct vcs_zcode_work_request_v1 *request,
    struct vcs_zcode_work_admission_v1 *admission,
    struct vcs_zcode_work_review_result_v1 *result)
{
    struct zcl_codec_reader reader; uint8_t magic[8];
    struct vcs_zcode_work_swarm_message q, a, r;
    zcl_codec_reader_init(&reader, wire, len);
    if (!zcl_codec_read_bytes(&reader, magic, sizeof(magic)) ||
        memcmp(magic, "ZCRPEND1", 8) != 0 ||
        !zcl_codec_read_u64le(&reader, peer) || !*peer ||
        !zcl_codec_read_i64le(&reader, observed_at) || *observed_at <= 0 ||
        !review_recovery_read_frame(&reader, VCS_ZCODE_WORK_SWARM_REQUEST, &q) ||
        !review_recovery_read_frame(&reader, VCS_ZCODE_WORK_SWARM_ADMISSION, &a) ||
        !review_recovery_read_frame(&reader, VCS_ZCODE_WORK_SWARM_REVIEW_RESULT, &r) ||
        !zcl_codec_reader_finish(&reader) ||
        !review_recovery_bound(&q.body.request, &a.body.admission, &r.body.review_result))
        return false;
    *request = q.body.request; *admission = a.body.admission; *result = r.body.review_result;
    return true;
}

/* 1 = verified record, 0 = vacant, -1 = unreadable or corrupt (never reuse). */
int boot_review_recovery_load(struct node_db *ndb, unsigned slot,
    uint64_t *peer, int64_t *observed_at, struct vcs_zcode_work_request_v1 *request,
    struct vcs_zcode_work_admission_v1 *admission,
    struct vcs_zcode_work_review_result_v1 *result)
{
    char key[48]; uint8_t wire[REVIEW_RECOVERY_MAX]; size_t len = 0; bool present = false;
    if (!ndb || !peer || !observed_at || !request || !admission || !result ||
        !review_recovery_key(slot, key) ||
        !node_db_state_read(ndb, key, wire, sizeof(wire), &len, &present)) return -1;
    if (!present) return 0;
    return review_recovery_decode(wire, len, peer, observed_at, request, admission, result) ? 1 : -1;
}

static bool review_recovery_existing_valid(const uint8_t *wire, size_t len)
{
    uint64_t peer = 0; int64_t observed_at = 0;
    struct vcs_zcode_work_request_v1 request;
    struct vcs_zcode_work_admission_v1 admission;
    struct vcs_zcode_work_review_result_v1 result;
    return review_recovery_decode(wire, len, &peer, &observed_at,
                                  &request, &admission, &result);
}

/* Existing records are never overwritten, including corrupt records. */
static int review_recovery_find(struct node_db *ndb, const uint8_t *wire,
    size_t len, int *vacant)
{
    uint8_t existing[REVIEW_RECOVERY_MAX];
    *vacant = -1;
    for (unsigned i = 0; i < VCS_ZCODE_WORK_NODE_MAX_RESULTS; i++) {
        char key[48]; size_t old_len = 0; bool present = false;
        if (!review_recovery_key(i, key) || !node_db_state_read(ndb, key, existing,
                sizeof(existing), &old_len, &present)) return -2;
        if (!present) { if (*vacant < 0) *vacant = (int)i; continue; }
        /* Peer is a historical session locator; signed bytes define replay. */
        if (old_len == len && len >= 24 && memcmp(existing, wire, 8) == 0 &&
            memcmp(existing + 24, wire + 24, len - 24) == 0)
            return review_recovery_existing_valid(existing, old_len) ? (int)i : -2;
    }
    return -1;
}

int boot_review_recovery_store(struct node_db *ndb, uint64_t peer, int64_t observed_at,
    const struct vcs_zcode_work_request_v1 *request,
    const struct vcs_zcode_work_admission_v1 *admission,
    const struct vcs_zcode_work_review_result_v1 *result)
{
    uint8_t wire[REVIEW_RECOVERY_MAX]; size_t len = 0;
    if (!ndb || !request || !admission || !result ||
        !review_recovery_encode(peer, observed_at, request, admission, result, wire, &len)) return -1;
    int vacant = -1;
    int prior = review_recovery_find(ndb, wire, len, &vacant);
    if (prior >= 0) return prior;
    if (prior == -2) return -1;
    if (vacant < 0) return -1;
    char key[48];
    return review_recovery_key((unsigned)vacant, key) &&
        node_db_state_set(ndb, key, wire, len) ? vacant : -1;
}

bool boot_review_recovery_clear(struct node_db *ndb, unsigned slot)
{
    char key[48];
    return ndb && review_recovery_key(slot, key) && node_db_state_delete(ndb, key);
}

bool boot_review_recovery_on_time(
    const struct vcs_zcode_work_request_v1 *request,
    const struct vcs_zcode_work_admission_v1 *admission,
    const struct vcs_zcode_work_review_result_v1 *result, int64_t observed_at,
    int64_t event_deadline)
{
    int64_t finished = result->result.receipt.finished_unix;
    return event_deadline > 0 && observed_at < event_deadline &&
        finished < event_deadline && observed_at > 0 && observed_at < request->deadline_unix &&
        observed_at < admission->deadline_unix && finished > 0 &&
        finished <= observed_at && finished < request->deadline_unix && finished < admission->deadline_unix;
}

static bool review_recovery_hex_match(const char *hex, const uint8_t root[32])
{
    uint8_t parsed[32];
    return zcl_hex_decode_lower(hex, parsed, 32) && memcmp(parsed, root, 32) == 0;
}

static bool review_recovery_action_identity(struct node_db *ndb,
    const struct db_build_action *action)
{
    struct db_build_job job; char action_id[65], job_id[65];
    return db_build_job_find(ndb, action->job_id, &job) &&
        build_fabric_action_id(&job, action, action_id).ok &&
        strcmp(action_id, action->action_id) == 0 &&
        build_fabric_job_id(&job, action_id, job_id).ok &&
        strcmp(job_id, action->job_id) == 0 && strcmp(job_id, job.job_id) == 0;
}

static bool review_recovery_base_match(struct node_db *ndb,
    const struct db_build_action *review, const uint8_t *wire)
{
    char base_id[65]; struct db_build_action base;
    zcl_hex_encode(wire + 8, 32, base_id);
    return db_build_action_find(ndb, base_id, &base) &&
        review_recovery_action_identity(ndb, &base) &&
        strcmp(base.task_root_sha3, review->task_root_sha3) == 0 &&
        strcmp(base.candidate_root_sha3, review->candidate_root_sha3) == 0 &&
        strcmp(base.proof_policy_root_sha3, review->proof_policy_root_sha3) == 0 &&
        base.sequence >= 0 && review->sequence > 0 &&
        base.sequence == review->sequence - 1;
}

static bool review_recovery_binding_match(struct node_db *ndb,
    const struct db_build_proof_event *event, const struct db_build_action *review,
    const struct vcs_zcode_work_request_v1 *request,
    const struct vcs_zcode_work_review_result_v1 *result)
{
    struct db_build_proof_event original;
    uint8_t root[32], checked[32], *wire = NULL; size_t len = 0;
    bool ok = db_build_proof_event_requested(ndb, review->action_id,
            request->request_id, &original) &&
        strcmp(original.workspace, event->workspace) == 0 &&
        strcmp(original.task_root_sha3, event->task_root_sha3) == 0 &&
        strcmp(original.candidate_root_sha3, event->candidate_root_sha3) == 0 &&
        strcmp(original.proof_policy_root_sha3, event->proof_policy_root_sha3) == 0 &&
        zcl_hex_decode_lower(original.context_root_sha3, root, 32) &&
        vcs_object_load_raw_readonly_bounded(event->workspace, root, 72, &wire, &len) == 0 &&
        len == 72 && memcmp(wire, "ZCRBND1\n", 8) == 0;
    if (ok) {
        sha3_256(wire, len, checked);
        ok = memcmp(root, checked, 32) == 0 &&
            memcmp(wire + 40, result->result.receipt.evidence_root, 32) == 0 &&
            vcs_zcode_proof_set_object_valid(event->workspace, wire + 40);
    }
    if (ok) ok = review_recovery_base_match(ndb, review, wire);
    free(wire);
    return ok;
}

static bool review_recovery_receipt_match(struct node_db *ndb,
    const struct db_build_action *action, const char *receipt_id,
    const struct vcs_zcode_work_review_result_v1 *result)
{
    struct db_build_receipt row; struct db_build_worker worker;
    const struct vcs_zcode_work_receipt_v1 *receipt = &result->result.receipt;
    char worker_id[65], signature[129], lease[65], output[65];
    static const char domain[] = "zcl.build_worker.v1";
    struct sha3_256_ctx sha; uint8_t digest[32];
    sha3_256_init(&sha); sha3_256_write(&sha, (const uint8_t *)domain, sizeof(domain));
    sha3_256_write(&sha, receipt->signer_pubkey, 32); sha3_256_finalize(&sha, digest);
    zcl_hex_encode(digest, 32, worker_id);
    zcl_hex_encode(receipt->signature, 64, signature);
    zcl_hex_encode(receipt->lease_id, 32, lease);
    zcl_hex_encode(receipt->output_root, 32, output);
    return db_build_receipt_find(ndb, receipt_id, &row) &&
        db_build_worker_find(ndb, worker_id, &worker) &&
        review_recovery_hex_match(worker.signer_pubkey, receipt->signer_pubkey) &&
        strcmp(row.receipt_id, receipt_id) == 0 &&
        strcmp(row.work_receipt_sha3, receipt_id) == 0 &&
        strcmp(row.action_id, action->action_id) == 0 &&
        strcmp(row.action_sha3, action->action_id) == 0 &&
        strcmp(row.job_id, action->job_id) == 0 &&
        strcmp(row.worker_id, worker_id) == 0 &&
        strcmp(row.lease_id, lease) == 0 && strcmp(row.output_sha3, output) == 0 &&
        strcmp(row.signature, signature) == 0 &&
        row.exit_status == receipt->exit_status && row.created_at == receipt->finished_unix;
}

static bool review_recovery_event_match(struct node_db *ndb,
    const char *action_id, const char *receipt_id, uint64_t peer,
    int64_t observed_at, const struct vcs_zcode_work_request_v1 *request,
    const struct vcs_zcode_work_admission_v1 *admission,
    const struct vcs_zcode_work_review_result_v1 *result,
    struct db_build_proof_event *event)
{
    if (!db_build_proof_event_latest(ndb, action_id, event) ||
        strcmp(event->state, "RECEIPT_VERIFIED") != 0 || event->peer_id != peer ||
        event->request_id != request->request_id ||
        strcmp(event->receipt_root_sha3, receipt_id) != 0 ||
        !review_recovery_hex_match(event->task_root_sha3, request->task_root) ||
        !review_recovery_hex_match(event->candidate_root_sha3, request->candidate_root) ||
        !review_recovery_hex_match(event->proof_policy_root_sha3, request->proof_policy_root) ||
        !review_recovery_hex_match(event->context_root_sha3, request->context_root) ||
        !boot_review_recovery_on_time(request, admission, result, observed_at, event->deadline_at))
        return false;
    return true;
}

static bool review_recovery_committed_match(struct node_db *ndb, uint64_t peer,
    int64_t observed_at, const struct vcs_zcode_work_request_v1 *request,
    const struct vcs_zcode_work_admission_v1 *admission,
    const struct vcs_zcode_work_review_result_v1 *result)
{
    char action_id[65], receipt_id[65]; uint8_t receipt_root[32];
    zcl_hex_encode(request->action_root, 32, action_id);
    if (vcs_zcode_work_receipt_id(&result->result.receipt, receipt_root) != VCS_ZCODE_DEV_OK)
        return false;
    zcl_hex_encode(receipt_root, 32, receipt_id);
    struct db_build_proof_event event; struct db_build_action action;
    if (!review_recovery_event_match(ndb, action_id, receipt_id, peer, observed_at,
                                     request, admission, result, &event))
        return false;
    return db_build_action_find(ndb, action_id, &action) &&
        review_recovery_action_identity(ndb, &action) &&
        strcmp(action.kind, VCS_BUILD_ACTION_KIND_REVIEW_V1) == 0 &&
        review_recovery_hex_match(action.task_root_sha3, request->task_root) &&
        review_recovery_hex_match(action.candidate_root_sha3, request->candidate_root) &&
        review_recovery_hex_match(action.proof_policy_root_sha3, request->proof_policy_root) &&
        review_recovery_hex_match(action.input_root_sha3, request->input_root) &&
        review_recovery_hex_match(action.context_root_sha3, request->context_root) &&
        review_recovery_receipt_match(ndb, &action, receipt_id, result) &&
        review_recovery_binding_match(ndb, &event, &action, request, result);
}

/* Reconcile a crash after the receipt and its projection committed but before
 * the pending slot was cleared. A mismatch leaves the exact slot untouched. */
bool boot_review_recovery_reconcile(struct node_db *ndb, unsigned slot)
{
    if (!ndb || !node_db_begin(ndb)) return false;
    uint64_t peer = 0; int64_t observed_at = 0;
    struct vcs_zcode_work_request_v1 request;
    struct vcs_zcode_work_admission_v1 admission;
    struct vcs_zcode_work_review_result_v1 result;
    bool ok = boot_review_recovery_load(ndb, slot, &peer, &observed_at,
        &request, &admission, &result) == 1 &&
        review_recovery_committed_match(ndb, peer, observed_at, &request, &admission, &result) &&
        boot_review_recovery_clear(ndb, slot) && node_db_commit(ndb);
    if (!ok && !node_db_rollback(ndb))
        LOG_ERROR("net.zcode_swarm", "Could not undo the database changes while recovering a review; check the database error logs before retrying");
    return ok;
}

#define REVIEW_TERMINAL_BYTES (8u + 1u + 3u * 32u)

static bool review_terminal_key(unsigned slot, char key[48])
{
    int n = snprintf(key, 48, "zcode.review.terminal.v1.%02u", slot);
    return slot < VCS_ZCODE_WORK_NODE_MAX_RESULTS && n > 0 && n < 48;
}

/* Fixed diagnostic slots are never overwritten; exact replay may reuse one. */
static bool review_terminal_pointer_store(struct node_db *ndb,
                                          const uint8_t pointer[REVIEW_TERMINAL_BYTES])
{
    int vacant = -1;
    for (unsigned i = 0; i < VCS_ZCODE_WORK_NODE_MAX_RESULTS; i++) {
        char key[48]; bool exists = false;
        if (!review_terminal_key(i, key) || !node_db_state_contains(ndb, key, &exists))
            return false;
        if (!exists) { if (vacant < 0) vacant = (int)i; continue; }
        uint8_t prior[REVIEW_TERMINAL_BYTES + 1u]; size_t len = 0; bool present = false;
        if (!node_db_state_read(ndb, key, prior, sizeof(prior), &len, &present))
            return false;
        if (present && len == REVIEW_TERMINAL_BYTES && memcmp(prior, pointer, len) == 0)
            return true;
    }
    if (vacant < 0) return false;
    char key[48];
    return review_terminal_key((unsigned)vacant, key) &&
        node_db_state_set(ndb, key, pointer, REVIEW_TERMINAL_BYTES);
}

static bool review_terminal_roots_match(struct node_db *ndb,
    const struct db_build_proof_event *event, const struct db_build_action *action,
    const struct vcs_zcode_work_request_v1 *request,
    const struct vcs_zcode_work_review_result_v1 *result)
{
    return review_recovery_hex_match(event->task_root_sha3, request->task_root) &&
        review_recovery_hex_match(event->candidate_root_sha3, request->candidate_root) &&
        review_recovery_hex_match(event->proof_policy_root_sha3, request->proof_policy_root) &&
        review_recovery_hex_match(event->context_root_sha3, request->context_root) &&
        review_recovery_hex_match(action->task_root_sha3, request->task_root) &&
        review_recovery_hex_match(action->candidate_root_sha3, request->candidate_root) &&
        review_recovery_hex_match(action->proof_policy_root_sha3, request->proof_policy_root) &&
        review_recovery_hex_match(action->input_root_sha3, request->input_root) &&
        review_recovery_hex_match(action->context_root_sha3, request->context_root) &&
        review_recovery_binding_match(ndb, event, action, request, result);
}

static int review_terminal_authority(struct node_db *ndb, uint64_t peer,
    const struct vcs_zcode_work_request_v1 *request,
    const struct vcs_zcode_work_review_result_v1 *result,
    struct db_build_proof_event *event, uint8_t *reason)
{
    char action_id[65]; struct db_build_action action;
    zcl_hex_encode(request->action_root, 32, action_id);
    if (!db_build_proof_event_latest(ndb, action_id, event) ||
        !db_build_action_find(ndb, action_id, &action)) return -1;
    *reason = strcmp(event->state, "SUPERSEDED") == 0 ? 1u :
              strcmp(action.state, "CANCELLED") == 0 ? 2u : 0u;
    if (!*reason) return 0;
    if (event->peer_id != peer || event->request_id != request->request_id ||
        strcmp(action.kind, VCS_BUILD_ACTION_KIND_REVIEW_V1) != 0 ||
        !review_recovery_action_identity(ndb, &action)) return -1;
    uint8_t receipt[32];
    if (vcs_zcode_work_receipt_id(&result->result.receipt, receipt) != VCS_ZCODE_DEV_OK ||
        (event->receipt_root_sha3[0] &&
         !review_recovery_hex_match(event->receipt_root_sha3, receipt))) return -1;
    return review_terminal_roots_match(ndb, event, &action, request, result) ? 1 : -1;
}

static bool review_terminal_preserve(const char *workspace, const uint8_t *wire,
    size_t wire_len, uint8_t root[32])
{
    sha3_256(wire, wire_len, root);
    if (!vcs_object_put_addressed(workspace, root, wire, wire_len)) return false;
    uint8_t *check = NULL; size_t check_len = 0;
    bool ok = vcs_object_load_raw_readonly_bounded(workspace, root, wire_len,
            &check, &check_len) == 0 && check_len == wire_len &&
        memcmp(check, wire, wire_len) == 0;
    free(check);
    return ok;
}

static bool review_terminal_write(struct node_db *ndb, const struct db_build_proof_event *event,
    const struct vcs_zcode_work_review_result_v1 *result, uint8_t reason,
    const uint8_t *wire, size_t len)
{
    uint8_t pointer[REVIEW_TERMINAL_BYTES] = {0}, receipt[32];
    memcpy(pointer, "ZCRTERM1", 8); pointer[8] = reason;
    bool ok = review_terminal_preserve(event->workspace, wire, len, pointer + 9) &&
        zcl_hex_decode_lower(event->event_root, pointer + 41, 32) &&
        vcs_zcode_work_receipt_id(&result->result.receipt, receipt) == VCS_ZCODE_DEV_OK;
    if (ok) memcpy(pointer + 73, receipt, 32);
    return ok && review_terminal_pointer_store(ndb, pointer);
}

/* Preserve exact signed bytes and the terminal event before reusing a slot.
 * 1 means archived, 0 means not terminal, -1 means retain/backpressure. */
int boot_review_recovery_archive_terminal(struct node_db *ndb, unsigned slot)
{
    if (!ndb || !node_db_begin(ndb)) return -1;
    char key[48]; uint8_t wire[REVIEW_RECOVERY_MAX]; size_t len = 0; bool present = false;
    uint64_t peer = 0; int64_t observed = 0;
    struct vcs_zcode_work_request_v1 request;
    struct vcs_zcode_work_admission_v1 admission;
    struct vcs_zcode_work_review_result_v1 result;
    bool loaded = review_recovery_key(slot, key) &&
        node_db_state_read(ndb, key, wire, sizeof(wire), &len, &present) && present &&
        review_recovery_decode(wire, len, &peer, &observed, &request, &admission, &result);
    struct db_build_proof_event event; uint8_t reason = 0;
    int terminal = loaded ? review_terminal_authority(ndb, peer, &request, &result, &event, &reason) : -1;
    if (terminal != 1) {
        if (!node_db_rollback(ndb))
            LOG_ERROR("net.zcode_swarm", "review terminal inspection rollback failed");
        return terminal;
    }
    bool ok = review_terminal_write(ndb, &event, &result, reason, wire, len) &&
        boot_review_recovery_clear(ndb, slot) && node_db_commit(ndb);
    if (!ok && !node_db_rollback(ndb))
        LOG_ERROR("net.zcode_swarm", "review terminal archive rollback failed");
    return ok ? 1 : -1;
}
