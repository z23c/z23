/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Signed review-result fanout and bounded requester delivery. */
#include "zcode_work_node_internal.h"
#include <string.h>

static bool work_review_admission_live(const struct vcs_zcode_work_node *node,
    const struct work_track *track, int64_t now);
static enum vcs_zcode_work_node_result review_publish_status(
    const struct vcs_zcode_work_node *node, const struct work_track *track,
    const struct vcs_zcode_work_review_result_v1 *review, int64_t now)
{
    enum vcs_zcode_work_node_result status =
        zcode_work_result_precheck_internal(node, track, &review->result);
    if (status != VCS_ZCODE_WORK_NODE_OK) return status;
    if (now >= track->request.deadline_unix ||
        now >= node->slots[track->worker_slot].deadline_unix)
        return VCS_ZCODE_WORK_NODE_LEASE_EXPIRED;
    uint8_t lease_id[32];
    if (!work_review_admission_live(node, track, now) || !node->has_local_signer ||
        !vcs_zcode_work_review_lease_id(&track->request, &track->signed_admission,
                                        node->local_signer_pubkey, lease_id) ||
        memcmp(lease_id, review->result.receipt.lease_id, 32) != 0 ||
        !vcs_zcode_work_review_result_verify(&track->request, review,
                                              node->local_signer_pubkey))
        return VCS_ZCODE_WORK_NODE_BINDING;
    return VCS_ZCODE_WORK_NODE_OK;
}

enum vcs_zcode_work_node_result vcs_zcode_work_node_publish_review_result(
    struct vcs_zcode_work_node *node, uint64_t peer,
    const struct vcs_zcode_work_review_result_v1 *review, int64_t now, size_t *queued)
{
    if (queued) *queued = 0;
    if (!node || !review || now < 0) return VCS_ZCODE_WORK_NODE_MALFORMED;
    pthread_mutex_lock(&node->lock);
    struct work_track *track = zcode_work_find_track_internal(
        node, peer, review->result.request_id, true);
    enum vcs_zcode_work_node_result status = review_publish_status(node, track, review, now);
    if (status == VCS_ZCODE_WORK_NODE_OK) {
        struct vcs_zcode_work_swarm_message message = {
            .type = VCS_ZCODE_WORK_SWARM_REVIEW_RESULT,
            .body.review_result = *review,
        };
        if (!zcode_work_queue_frame_internal(node, peer, &message)) {
            status = VCS_ZCODE_WORK_NODE_FULL;
        } else {
            track->finished = true;
            track->has_result = true;
            track->result = review->result;
            track->has_review_result = true;
            track->review_result = *review;
            track->result_last_queued = 0;
            memset(&node->slots[track->worker_slot], 0,
                   sizeof(node->slots[track->worker_slot]));
            if (queued) *queued = 1;
        }
    }
    pthread_mutex_unlock(&node->lock);
    return status;
}

enum vcs_zcode_work_node_result zcode_work_handle_review_result_internal(
    struct vcs_zcode_work_node *node, int peer_at, uint64_t peer,
    const struct vcs_zcode_work_review_result_v1 *review, int64_t now)
{
    struct work_track *track = zcode_work_find_track_internal(
        node, peer, review->result.request_id, false);
    if (!track) return VCS_ZCODE_WORK_NODE_UNREQUESTED;
    if (!vcs_zcode_work_review_result_verify(
            &track->request, review, track->worker_signer))
        return VCS_ZCODE_WORK_NODE_BINDING;
    if (track->finished) {
        if (!track->has_review_result ||
            memcmp(track->review_result.carrier_root, review->carrier_root, 32) ||
            memcmp(track->review_result.signature, review->signature, 64))
            return VCS_ZCODE_WORK_NODE_REPLAY;
        return zcode_work_handle_result_internal(node, peer_at, peer, &review->result, now);
    }
    size_t slot = (node->result_pos + node->result_count) %
                  VCS_ZCODE_WORK_NODE_MAX_RESULTS;
    enum vcs_zcode_work_node_result status =
        zcode_work_handle_result_internal(node, peer_at, peer, &review->result, now);
    if (status == VCS_ZCODE_WORK_NODE_OK) {
        node->results[slot].has_review_result = true;
        node->results[slot].review_result = *review;
        track->has_review_result = true;
        track->review_result = *review;
    }
    return status;
}

static bool work_review_result_read(struct vcs_zcode_work_node *node,
    uint64_t *peer_out, struct vcs_zcode_work_review_result_v1 *out, bool pop)
{
    if (!node || !peer_out || !out) return false;
    pthread_mutex_lock(&node->lock);
    bool present = node->result_count > 0 &&
        node->results[node->result_pos].has_review_result;
    if (present) {
        *peer_out = node->results[node->result_pos].peer;
        *out = node->results[node->result_pos].review_result;
        if (pop) {
            node->result_pos = (node->result_pos + 1u) % VCS_ZCODE_WORK_NODE_MAX_RESULTS;
            node->result_count--;
        }
    }
    pthread_mutex_unlock(&node->lock);
    return present;
}

bool vcs_zcode_work_node_peek_review_result(
    struct vcs_zcode_work_node *node, uint64_t *peer_out,
    struct vcs_zcode_work_review_result_v1 *out)
{
    return work_review_result_read(node, peer_out, out, false);
}

bool vcs_zcode_work_node_next_review_result(
    struct vcs_zcode_work_node *node, uint64_t *peer_out,
    struct vcs_zcode_work_review_result_v1 *out)
{
    return work_review_result_read(node, peer_out, out, true);
}

static bool work_plain_result_read(struct vcs_zcode_work_node *node,
    uint64_t *peer_out, struct vcs_zcode_work_result_v1 *out, bool pop)
{
    if (!node || !peer_out || !out) return false;
    pthread_mutex_lock(&node->lock);
    bool present = node->result_count > 0 &&
        !node->results[node->result_pos].has_review_result;
    if (present) {
        *peer_out = node->results[node->result_pos].peer;
        *out = node->results[node->result_pos].result;
        if (pop) {
            node->result_pos = (node->result_pos + 1u) % VCS_ZCODE_WORK_NODE_MAX_RESULTS;
            node->result_count--;
        }
    }
    pthread_mutex_unlock(&node->lock);
    return present;
}

bool vcs_zcode_work_node_peek_result(struct vcs_zcode_work_node *node,
    uint64_t *peer_out, struct vcs_zcode_work_result_v1 *out)
{
    return work_plain_result_read(node, peer_out, out, false);
}

bool vcs_zcode_work_node_next_result(struct vcs_zcode_work_node *node,
    uint64_t *peer_out, struct vcs_zcode_work_result_v1 *out)
{
    return work_plain_result_read(node, peer_out, out, true);
}

static bool work_review_track_ready(const struct vcs_zcode_work_node *node,
                                    const struct work_track *track)
{
    return track && track->receiver_admitted && track->admission_sent &&
        track->has_signed_admission && !track->finished && !track->cancelled &&
        !track->expired && track->request.work_kind == VCS_ZCODE_WORK_REVIEW &&
        track->worker_slot < sizeof(node->slots) / sizeof(node->slots[0]);
}

static bool work_review_admission_live(const struct vcs_zcode_work_node *node,
    const struct work_track *track, int64_t now)
{
    if (!work_review_track_ready(node, track)) return false;
    const struct work_slot *slot = &node->slots[track->worker_slot];
    return slot->used && slot->action_ready &&
        slot->generation == track->lease_generation &&
        now < slot->deadline_unix && now < track->request.deadline_unix &&
        vcs_zcode_work_same_action_binding(&slot->binding, &track->request) &&
        track->signed_admission.slot == track->worker_slot &&
        track->signed_admission.lease_generation == slot->generation &&
        track->signed_admission.deadline_unix == slot->deadline_unix;
}

bool vcs_zcode_work_node_review_admission(
    struct vcs_zcode_work_node *node, uint64_t peer, uint64_t request_id,
    int64_t now, struct vcs_zcode_work_request_v1 *request,
    struct vcs_zcode_work_admission_v1 *admission)
{
    if (!node || !peer || !request_id || now < 0 || !request || !admission)
        return false;
    pthread_mutex_lock(&node->lock);
    struct work_track *track = zcode_work_find_track_internal(node, peer, request_id, true);
    bool ok = work_review_admission_live(node, track, now);
    if (ok) { *request = track->request; *admission = track->signed_admission; }
    pthread_mutex_unlock(&node->lock);
    return ok;
}

bool vcs_zcode_work_node_request_admission(
    struct vcs_zcode_work_node *node, uint64_t peer, uint64_t request_id,
    struct vcs_zcode_work_request_v1 *request,
    struct vcs_zcode_work_admission_v1 *admission)
{
    if (!node || !peer || !request_id || !request || !admission) return false;
    pthread_mutex_lock(&node->lock);
    struct work_track *track = zcode_work_find_track_internal(node, peer, request_id, false);
    bool ok = track && track->has_signed_admission && !track->cancelled &&
        track->request.work_kind == VCS_ZCODE_WORK_REVIEW &&
        (track->signed_admission.disposition == VCS_ZCODE_WORK_ADMISSION_GRANTED ||
         track->signed_admission.disposition == VCS_ZCODE_WORK_ADMISSION_ATTACHED) &&
        vcs_zcode_work_admission_verify_for_request(&track->request,
            &track->signed_admission, track->worker_signer);
    if (ok) { *request = track->request; *admission = track->signed_admission; }
    pthread_mutex_unlock(&node->lock);
    return ok;
}

size_t vcs_zcode_work_node_result_count(struct vcs_zcode_work_node *node)
{
    if (!node) return 0;
    pthread_mutex_lock(&node->lock);
    size_t count = node->result_count;
    pthread_mutex_unlock(&node->lock);
    return count;
}

enum vcs_zcode_work_review_defer vcs_zcode_work_node_defer_review_result(
    struct vcs_zcode_work_node *node, uint64_t peer,
    const struct vcs_zcode_work_review_result_v1 *expected)
{
    if (!node || !peer || !expected) return VCS_ZCODE_WORK_REVIEW_DEFER_STALE;
    pthread_mutex_lock(&node->lock);
    struct work_result_event *head = &node->results[node->result_pos];
    enum vcs_zcode_work_review_defer result = VCS_ZCODE_WORK_REVIEW_DEFER_STALE;
    if (node->result_count && head->has_review_result && head->peer == peer &&
        vcs_zcode_work_same_result(&head->review_result.result, &expected->result) &&
        memcmp(head->review_result.request_root, expected->request_root, 32) == 0 &&
        memcmp(head->review_result.carrier_root, expected->carrier_root, 32) == 0 &&
        memcmp(head->review_result.signature, expected->signature, 64) == 0) {
        result = VCS_ZCODE_WORK_REVIEW_DEFER_ALONE;
        if (node->result_count > 1) {
            size_t tail = (node->result_pos + node->result_count) %
                          VCS_ZCODE_WORK_NODE_MAX_RESULTS;
            node->results[tail] = *head;
            node->result_pos = (node->result_pos + 1u) % VCS_ZCODE_WORK_NODE_MAX_RESULTS;
            result = VCS_ZCODE_WORK_REVIEW_DEFER_MOVED;
        }
    }
    pthread_mutex_unlock(&node->lock);
    return result;
}
