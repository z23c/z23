/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Signed review-result fanout and bounded requester delivery. */
#include "zcode_work_node_internal.h"
#include <string.h>
enum vcs_zcode_work_node_result vcs_zcode_work_node_publish_review_result(
    struct vcs_zcode_work_node *node, uint64_t peer,
    const struct vcs_zcode_work_review_result_v1 *review, int64_t now, size_t *queued)
{
    if (queued) *queued = 0;
    if (!node || !review || now < 0) return VCS_ZCODE_WORK_NODE_MALFORMED;
    pthread_mutex_lock(&node->lock);
    struct work_track *track = zcode_work_find_track_internal(
        node, peer, review->result.request_id, true);
    enum vcs_zcode_work_node_result status =
        zcode_work_result_precheck_internal(node, track, &review->result);
    if (status == VCS_ZCODE_WORK_NODE_OK &&
        (now >= track->request.deadline_unix ||
         now >= node->slots[track->worker_slot].deadline_unix))
        status = VCS_ZCODE_WORK_NODE_LEASE_EXPIRED;
    if (status == VCS_ZCODE_WORK_NODE_OK &&
        (!node->has_local_signer || !vcs_zcode_work_review_result_verify(
            &track->request, review, node->local_signer_pubkey)))
        status = VCS_ZCODE_WORK_NODE_BINDING;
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
