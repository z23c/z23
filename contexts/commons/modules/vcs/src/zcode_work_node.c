/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Bounded requester-owned ZCODE work state over package peers. */

#include "vcs/zcode_work_node.h"
#include "zcode_work_node_internal.h"

#include "base/bytes.h"
#include "util/log_macros.h"
#include "util/safe_alloc.h"

#include <pthread.h>
#include <stdlib.h>
#include <string.h>


static struct vcs_zcode_work_node *g_work_node;


struct vcs_zcode_work_node *vcs_zcode_work_node_create(void)
{
    struct vcs_zcode_work_node *node =
        zcl_malloc(sizeof(*node), "zcode.work_node");
    if (!node) return NULL;
    memset(node, 0, sizeof(*node));
    if (pthread_mutex_init(&node->lock, NULL) != 0) {
        free(node);
        LOG_NULL("vcs.work_node", "mutex initialization failed");
    }
    return node;
}

void vcs_zcode_work_node_free(struct vcs_zcode_work_node *node)
{
    if (!node) return;
    memset(node->local_signer_secret, 0, sizeof(node->local_signer_secret));
    pthread_mutex_destroy(&node->lock);
    free(node);
}

bool vcs_zcode_work_node_set_local_signer(
    struct vcs_zcode_work_node *node, const uint8_t secret[32],
    const uint8_t pubkey[32])
{
    if (!node || !secret || !pubkey) return false;
    if (!zcl_bytes_any_set(pubkey, 32)) return false;
    pthread_mutex_lock(&node->lock);
    bool compatible = !node->has_local_capability ||
        memcmp(node->local_capability.signer_pubkey, pubkey, 32) == 0;
    if (compatible) {
        memcpy(node->local_signer_secret, secret, 32);
        memcpy(node->local_signer_pubkey, pubkey, 32);
        node->has_local_signer = true;
    }
    pthread_mutex_unlock(&node->lock);
    return compatible;
}

void vcs_zcode_work_node_set_global(struct vcs_zcode_work_node *node)
{
    g_work_node = node;
}

struct vcs_zcode_work_node *vcs_zcode_work_node_global(void)
{
    return g_work_node;
}


static int work_peer_slot(const struct vcs_zcode_work_node *node,
                          uint64_t peer)
{
    for (size_t i = 0; i < VCS_ZCODE_WORK_NODE_MAX_PEERS; i++)
        if (node->peers[i].used && node->peers[i].id == peer) return (int)i;
    return -1;
}

/* Transport sessions are not worker identities.  A full node can have more
 * than one authenticated connection to the same worker signer, and each
 * session may carry the same signed slot advertisement.  Count requester-
 * owned outstanding leases by signer so duplicate sessions cannot multiply
 * one physical worker's capacity.  The signed queue_headroom remains an
 * upper bound; this local projection only subtracts leases this requester
 * already owns.  Caller holds node->lock. */
struct vcs_zcode_work_capability_v1
zcode_work_node_effective_capability_internal(
    const struct vcs_zcode_work_node *node, int peer_at)
{
    struct vcs_zcode_work_capability_v1 effective =
        node->peers[peer_at].capability;
    if (node->peers[peer_at].busy_observed)
        effective.queue_headroom = 0;
    uint16_t active = 0;
    for (size_t i = 0; i < sizeof(node->tracks) / sizeof(node->tracks[0]); i++) {
        const struct work_track *track = &node->tracks[i];
        if (!track->used || track->inbound || track->finished ||
            track->cancelled || track->expired)
            continue;
        if (memcmp(track->worker_signer, effective.signer_pubkey, 32) == 0 &&
            active < UINT16_MAX)
            active++;
    }
    uint16_t local_headroom = active < effective.slots
        ? (uint16_t)(effective.slots - active) : 0;
    if (effective.queue_headroom > local_headroom)
        effective.queue_headroom = local_headroom;
    return effective;
}

bool zcode_work_queue_frame_internal(struct vcs_zcode_work_node *node, uint64_t peer,
                             const struct vcs_zcode_work_swarm_message *message)
{
    if (node->outbound_count >= VCS_ZCODE_WORK_NODE_MAX_OUTBOUND) return false;
    size_t slot = (node->outbound_pos + node->outbound_count) %
                  VCS_ZCODE_WORK_NODE_MAX_OUTBOUND;
    struct work_frame *frame = &node->outbound[slot];
    if (!vcs_zcode_work_swarm_serialize(message, frame->bytes,
                                         sizeof(frame->bytes), &frame->len))
        return false;
    frame->peer = peer;
    node->outbound_count++;
    return true;
}

static bool work_advertise_locked(struct vcs_zcode_work_node *node,
                                  uint64_t peer)
{
    if (!node->has_local_capability) return true;
    struct vcs_zcode_work_swarm_message message = {
        .type = VCS_ZCODE_WORK_SWARM_CAPABILITY,
    };
    message.body.capability = node->local_capability;
    return zcode_work_queue_frame_internal(node, peer, &message);
}

bool vcs_zcode_work_node_peer_add(struct vcs_zcode_work_node *node,
                                  uint64_t peer)
{
    if (!node || peer == 0) LOG_FAIL("vcs.work_node", "invalid peer add");
    pthread_mutex_lock(&node->lock);
    int existing = work_peer_slot(node, peer);
    if (existing >= 0) { pthread_mutex_unlock(&node->lock); return true; }
    bool ok = false;
    for (size_t i = 0; i < VCS_ZCODE_WORK_NODE_MAX_PEERS; i++) {
        if (node->peers[i].used) continue;
        node->peers[i].used = true;
        node->peers[i].id = peer;
        ok = work_advertise_locked(node, peer);
        if (!ok) memset(&node->peers[i], 0, sizeof(node->peers[i]));
        break;
    }
    pthread_mutex_unlock(&node->lock);
    return ok;
}

void vcs_zcode_work_node_peer_drop(struct vcs_zcode_work_node *node,
                                   uint64_t peer)
{
    if (!node || peer == 0) return;
    pthread_mutex_lock(&node->lock);
    int slot = work_peer_slot(node, peer);
    if (slot >= 0) memset(&node->peers[slot], 0, sizeof(node->peers[slot]));
    /* A transport session does not own a worker slot. Inbound tracks survive
     * disconnect until their signed lease expires, is cancelled, or finishes. */
    size_t kept = 0;
    for (size_t i = 0; i < node->outbound_count; i++) {
        size_t src = (node->outbound_pos + i) %
                     VCS_ZCODE_WORK_NODE_MAX_OUTBOUND;
        if (node->outbound[src].peer == peer) continue;
        size_t dst = (node->outbound_pos + kept) %
                     VCS_ZCODE_WORK_NODE_MAX_OUTBOUND;
        if (dst != src) node->outbound[dst] = node->outbound[src];
        kept++;
    }
    node->outbound_count = kept;
    pthread_mutex_unlock(&node->lock);
}

bool vcs_zcode_work_node_peer_present(struct vcs_zcode_work_node *node,
                                      uint64_t peer)
{
    if (!node || peer == 0) return false;
    pthread_mutex_lock(&node->lock);
    bool present = work_peer_slot(node, peer) >= 0;
    pthread_mutex_unlock(&node->lock);
    return present;
}

static void work_expire_tracks(struct vcs_zcode_work_node *node, int64_t now)
{
    for (size_t i = 0; i < sizeof(node->tracks) / sizeof(node->tracks[0]); i++) {
        struct work_track *track = &node->tracks[i];
        if (!track->used || track->finished || track->cancelled ||
            track->expired ||
            now < track->request.deadline_unix)
            continue;
        /* Keep the immutable request binding after its lease expires.  A
         * worker may still finish an already-running child; retaining this
         * bounded tombstone lets publish_result name WORK_LEASE_EXPIRED
         * instead of silently losing the result as "unrequested". */
        track->expired = true;
    }
}

static void work_expire_slots(struct vcs_zcode_work_node *node, int64_t now)
{
    for (size_t i = 0; i < sizeof(node->slots) / sizeof(node->slots[0]); i++) {
        struct work_slot *slot = &node->slots[i];
        if (!slot->used || now < slot->deadline_unix) continue;
        for (size_t j = 0;
             j < sizeof(node->tracks) / sizeof(node->tracks[0]); j++) {
            struct work_track *track = &node->tracks[j];
            if (track->used && track->inbound && track->worker_slot == i &&
                !track->finished && !track->cancelled)
                track->expired = true;
        }
        memset(slot, 0, sizeof(*slot));
    }
}

static void work_compact_requests(struct vcs_zcode_work_node *node,
                                  int64_t now)
{
    size_t kept = 0;
    for (size_t i = 0; i < node->request_count; i++) {
        size_t src = (node->request_pos + i) %
                     VCS_ZCODE_WORK_NODE_MAX_REQUESTS;
        if (node->requests[src].request.deadline_unix <= now) continue;
        size_t dst = (node->request_pos + kept) %
                     VCS_ZCODE_WORK_NODE_MAX_REQUESTS;
        if (dst != src) node->requests[dst] = node->requests[src];
        kept++;
    }
    node->request_count = kept;
}

static void work_compact_outbound(struct vcs_zcode_work_node *node,
                                  int64_t now)
{
    size_t kept = 0;
    for (size_t i = 0; i < node->outbound_count; i++) {
        size_t src = (node->outbound_pos + i) %
                     VCS_ZCODE_WORK_NODE_MAX_OUTBOUND;
        struct vcs_zcode_work_swarm_message message;
        bool expired = vcs_zcode_work_swarm_parse(
                node->outbound[src].bytes, node->outbound[src].len,
                &message) &&
            message.type == VCS_ZCODE_WORK_SWARM_REQUEST &&
            message.body.request.deadline_unix <= now;
        if (expired) continue;
        size_t dst = (node->outbound_pos + kept) %
                     VCS_ZCODE_WORK_NODE_MAX_OUTBOUND;
        if (dst != src) node->outbound[dst] = node->outbound[src];
        kept++;
    }
    node->outbound_count = kept;
}

void vcs_zcode_work_node_tick(struct vcs_zcode_work_node *node, int64_t now)
{
    if (!node || now < 0) return;
    pthread_mutex_lock(&node->lock);
    work_expire_tracks(node, now);
    work_expire_slots(node, now);
    work_compact_requests(node, now);
    work_compact_outbound(node, now);
    pthread_mutex_unlock(&node->lock);
}

bool vcs_zcode_work_node_set_local_capability(
    struct vcs_zcode_work_node *node,
    const struct vcs_zcode_work_capability_v1 *capability)
{
    if (!node || !capability || !vcs_zcode_work_capability_verify(capability))
        return false;
    pthread_mutex_lock(&node->lock);
    if (node->has_local_signer &&
        memcmp(node->local_signer_pubkey, capability->signer_pubkey, 32) != 0) {
        pthread_mutex_unlock(&node->lock);
        return false;
    }
    node->local_capability = *capability;
    node->has_local_capability = true;
    bool ok = true;
    for (size_t i = 0; i < VCS_ZCODE_WORK_NODE_MAX_PEERS; i++)
        if (node->peers[i].used &&
            !work_advertise_locked(node, node->peers[i].id)) ok = false;
    pthread_mutex_unlock(&node->lock);
    return ok;
}

void vcs_zcode_work_node_clear_local_capability(struct vcs_zcode_work_node *node)
{
    if (!node) return;
    pthread_mutex_lock(&node->lock);
    node->has_local_capability = false;
    memset(&node->local_capability, 0, sizeof(node->local_capability));
    size_t kept = 0;
    for (size_t i = 0; i < node->outbound_count; i++) {
        size_t src = (node->outbound_pos + i) % VCS_ZCODE_WORK_NODE_MAX_OUTBOUND;
        struct vcs_zcode_work_swarm_message msg;
        if (vcs_zcode_work_swarm_parse(node->outbound[src].bytes, node->outbound[src].len, &msg) &&
            msg.type == VCS_ZCODE_WORK_SWARM_CAPABILITY) continue;
        size_t dst = (node->outbound_pos + kept++) % VCS_ZCODE_WORK_NODE_MAX_OUTBOUND;
        if (dst != src) node->outbound[dst] = node->outbound[src];
    }
    node->outbound_count = kept;
    pthread_mutex_unlock(&node->lock);
}
bool vcs_zcode_work_node_has_local_capability(struct vcs_zcode_work_node *node)
{
    if (!node) return false;
    pthread_mutex_lock(&node->lock);
    bool has = node->has_local_capability;
    pthread_mutex_unlock(&node->lock); return has;
}

bool vcs_zcode_work_node_peer_capability(
    struct vcs_zcode_work_node *node, uint64_t peer, int64_t now,
    struct vcs_zcode_work_capability_v1 *out)
{
    if (!node || !out) return false;
    pthread_mutex_lock(&node->lock);
    int slot = work_peer_slot(node, peer);
    bool ok = slot >= 0 && node->peers[slot].has_capability &&
              now < node->peers[slot].capability.expires_unix;
    if (ok) *out = zcode_work_node_effective_capability_internal(node, slot);
    pthread_mutex_unlock(&node->lock);
    return ok;
}

size_t vcs_zcode_work_node_capable_peers(
    struct vcs_zcode_work_node *node, int64_t now, uint64_t *peers,
    struct vcs_zcode_work_capability_v1 *capabilities, size_t max)
{
    if (!node || !peers || !capabilities || max == 0 || now < 0) return 0;
    pthread_mutex_lock(&node->lock);
    size_t count = 0;
    for (size_t i = 0; i < VCS_ZCODE_WORK_NODE_MAX_PEERS && count < max; i++) {
        if (!node->peers[i].used || !node->peers[i].has_capability ||
            now >= node->peers[i].capability.expires_unix)
            continue;
        peers[count] = node->peers[i].id;
        capabilities[count] = zcode_work_node_effective_capability_internal(node, (int)i);
        count++;
    }
    pthread_mutex_unlock(&node->lock);
    return count;
}

static int work_find_action_slot(const struct vcs_zcode_work_node *node,
                                 const uint8_t action_root[32])
{
    for (size_t i = 0; i < sizeof(node->slots) / sizeof(node->slots[0]); i++)
        if (node->slots[i].used &&
            memcmp(node->slots[i].binding.action_root, action_root, 32) == 0)
            return (int)i;
    return -1;
}

static int work_find_free_slot(const struct vcs_zcode_work_node *node)
{
    size_t limit = node->local_capability.slots;
    if (limit > sizeof(node->slots) / sizeof(node->slots[0]))
        limit = sizeof(node->slots) / sizeof(node->slots[0]);
    for (size_t i = 0; i < limit; i++)
        if (!node->slots[i].used) return (int)i;
    return -1;
}

static bool work_slot_has_active_track(const struct vcs_zcode_work_node *node,
                                       uint16_t slot)
{
    if (slot >= sizeof(node->slots) / sizeof(node->slots[0])) return false;
    /* An attached subscriber the receiver has not admitted yet still holds
     * the lease: count every live track of the slot's current generation. */
    for (size_t i = 0; i < sizeof(node->tracks) / sizeof(node->tracks[0]); i++) {
        const struct work_track *track = &node->tracks[i];
        if (track->used && track->inbound && track->worker_slot == slot &&
            track->lease_generation == node->slots[slot].generation &&
            !track->finished && !track->cancelled && !track->expired)
            return true;
    }
    return false;
}

static bool work_queue_admission(
    struct vcs_zcode_work_node *node, uint64_t peer,
    const struct vcs_zcode_work_request_v1 *request, uint8_t disposition,
    uint8_t reason, uint16_t slot, uint64_t generation, int64_t deadline,
    struct vcs_zcode_work_admission_v1 *admission_out)
{
    if (!node->has_local_signer) return false;
    struct vcs_zcode_work_swarm_message message = {
        .type = VCS_ZCODE_WORK_SWARM_ADMISSION,
    };
    struct vcs_zcode_work_admission_v1 *admission = &message.body.admission;
    admission->request_id = request->request_id;
    memcpy(admission->requester_pubkey, request->requester_pubkey, 32);
    memcpy(admission->action_root, request->action_root, 32);
    admission->lease_generation = generation;
    admission->deadline_unix = deadline;
    admission->slot = slot;
    admission->disposition = disposition;
    admission->reason = reason;
    if (!vcs_zcode_work_admission_seal(
            admission, node->local_signer_secret,
            node->local_signer_pubkey))
        return false;
    if (!zcode_work_queue_frame_internal(node, peer, &message)) return false;
    if (admission_out) *admission_out = *admission;
    return true;
}

struct work_track *zcode_work_find_track_internal(struct vcs_zcode_work_node *node,
                                          uint64_t peer, uint64_t request_id,
                                          bool inbound)
{
    for (size_t i = 0; i < sizeof(node->tracks) / sizeof(node->tracks[0]); i++)
        if (node->tracks[i].used && node->tracks[i].peer == peer &&
            node->tracks[i].inbound == inbound &&
            node->tracks[i].request.request_id == request_id)
            return &node->tracks[i];
    return NULL;
}

static bool work_event_matches(
    const struct work_track *track, uint64_t peer, uint64_t request_id)
{
    return track->peer == peer && track->request.request_id == request_id;
}

static bool work_track_has_pending_event(
    const struct vcs_zcode_work_node *node, const struct work_track *track)
{
    if (track->inbound) {
        for (size_t i = 0; i < node->request_count; i++) {
            size_t at = (node->request_pos + i) %
                        VCS_ZCODE_WORK_NODE_MAX_REQUESTS;
            if (work_event_matches(
                    track, node->requests[at].peer,
                    node->requests[at].request.request_id))
                return true;
        }
        for (size_t i = 0; i < node->cancel_count; i++) {
            size_t at = (node->cancel_pos + i) %
                        VCS_ZCODE_WORK_NODE_MAX_REQUESTS;
            if (work_event_matches(
                    track, node->cancels[at].peer,
                    node->cancels[at].cancel.request_id))
                return true;
        }
    } else {
        for (size_t i = 0; i < node->result_count; i++) {
            size_t at = (node->result_pos + i) %
                        VCS_ZCODE_WORK_NODE_MAX_RESULTS;
            if (work_event_matches(
                    track, node->results[at].peer,
                    node->results[at].result.request_id))
                return true;
        }
        for (size_t i = 0; i < node->admission_count; i++) {
            size_t at = (node->admission_pos + i) %
                        VCS_ZCODE_WORK_NODE_MAX_RESULTS;
            if (work_event_matches(
                    track, node->admissions[at].peer,
                    node->admissions[at].admission.request_id))
                return true;
        }
        for (size_t i = 0; i < node->progress_count; i++) {
            size_t at = (node->progress_pos + i) %
                        VCS_ZCODE_WORK_NODE_MAX_RESULTS;
            if (work_event_matches(
                    track, node->progresses[at].peer,
                    node->progresses[at].progress.request_id))
                return true;
        }
    }
    return false;
}

static struct work_track *work_add_track(
    struct vcs_zcode_work_node *node, int64_t now)
{
    for (size_t i = 0; i < sizeof(node->tracks) / sizeof(node->tracks[0]); i++)
        if (!node->tracks[i].used) return &node->tracks[i];
    /* Keep exact replay and late-result tombstones while space is free.
     * Under pressure, a past-deadline lease can no longer authorize work;
     * evicting it changes a late frame from LEASE_EXPIRED to UNREQUESTED,
     * both of which refuse it. Pending cancellation must still reach the
     * physical job, and a live local slot still owns its binding. */
    for (size_t i = 0; i < sizeof(node->tracks) / sizeof(node->tracks[0]); i++) {
        struct work_track *track = &node->tracks[i];
        if (now < track->request.deadline_unix ||
            (!track->finished && !track->cancelled && !track->expired) ||
            work_track_has_pending_event(node, track))
            continue;
        if (track->inbound && track->worker_slot <
                sizeof(node->slots) / sizeof(node->slots[0]) &&
            node->slots[track->worker_slot].used &&
            node->slots[track->worker_slot].generation ==
                track->lease_generation)
            continue;
        memset(track, 0, sizeof(*track));
        return track;
    }
    return NULL;
}

/* An unfinished outbound binding whose transport session is gone. Session ids
 * never return, so nothing can answer it there: a worker that finished while
 * the session was down queued its RESULT to that dead session. */
static bool work_outbound_session_lost(const struct vcs_zcode_work_node *node,
                                       const struct work_track *track)
{
    return track->used && !track->inbound && !track->finished &&
        !track->cancelled && !track->expired &&
        work_peer_slot(node, track->peer) < 0;
}

/* The exact binding may move to another session only when the old one can
 * no longer be answered: its signed lease is over, or its session is gone.
 * The receiving worker still admits it itself (it attaches to the live run
 * or replays the finished action under the same signed binding). */
static bool work_has_expired_outbound_binding(
    const struct vcs_zcode_work_node *node,
    const struct vcs_zcode_work_request_v1 *request)
{
    for (size_t i = 0; i < sizeof(node->tracks) / sizeof(node->tracks[0]); i++) {
        const struct work_track *track = &node->tracks[i];
        if (track->used && !track->inbound &&
            ((track->expired && !track->cancelled) ||
             work_outbound_session_lost(node, track)) &&
            track->request.request_id == request->request_id &&
            vcs_zcode_work_same_action_binding(&track->request, request))
            return true;
    }
    return false;
}

/* The binding now lives on its new session. Its lost-session track can
 * never be answered, so it stops holding requester-owned headroom. A no-op
 * unless this submit is the cross-session retry of that exact binding. */
static void work_supersede_lost_binding(
    struct vcs_zcode_work_node *node,
    const struct vcs_zcode_work_request_v1 *request)
{
    for (size_t i = 0; i < sizeof(node->tracks) / sizeof(node->tracks[0]); i++) {
        struct work_track *track = &node->tracks[i];
        if (work_outbound_session_lost(node, track) &&
            track->request.request_id == request->request_id &&
            vcs_zcode_work_same_action_binding(&track->request, request))
            track->expired = true;
    }
}

static void work_remove_queued_request(struct vcs_zcode_work_node *node,
                                       uint64_t peer, uint64_t request_id)
{
    size_t kept = 0;
    for (size_t i = 0; i < node->request_count; i++) {
        size_t src = (node->request_pos + i) %
                     VCS_ZCODE_WORK_NODE_MAX_REQUESTS;
        if (node->requests[src].peer == peer &&
            node->requests[src].request.request_id == request_id)
            continue;
        size_t dst = (node->request_pos + kept) %
                     VCS_ZCODE_WORK_NODE_MAX_REQUESTS;
        if (dst != src) node->requests[dst] = node->requests[src];
        kept++;
    }
    node->request_count = kept;
}

static enum vcs_zcode_work_node_result work_submit_peer_result(
    const struct vcs_zcode_work_node *node, int peer_at, int64_t now)
{
    if (peer_at < 0) return VCS_ZCODE_WORK_NODE_UNKNOWN_PEER;
    if (!node->peers[peer_at].has_capability ||
        now >= node->peers[peer_at].capability.expires_unix)
        return VCS_ZCODE_WORK_NODE_CAPABILITY_STALE;
    return VCS_ZCODE_WORK_NODE_OK;
}

static enum vcs_zcode_work_node_result work_submit_capability(
    struct vcs_zcode_work_node *node, int peer_at,
    const struct vcs_zcode_work_request_v1 *request, int64_t now,
    struct work_track *existing, bool capacity_retry,
    bool expired_cross_peer_retry, enum vcs_zcode_work_node_result result)
{
    if (result == VCS_ZCODE_WORK_NODE_OK && !existing) {
        bool allowed;
        if (expired_cross_peer_retry) {
            /* The old peer's signed lease is over, or its session is gone.
             * A different session still enforces its worker's live capacity
             * on receipt, so stale signed or requester-projected zero
             * headroom must not prevent sending this exact immutable retry
             * forever.  All other signed limits remain mandatory. */
            allowed = vcs_zcode_work_capability_matches(
                &node->peers[peer_at].capability, request, now);
        } else {
            struct vcs_zcode_work_capability_v1 effective =
                zcode_work_node_effective_capability_internal(node, peer_at);
            allowed = vcs_zcode_work_capability_allows(&effective, request, now);
        }
        if (!allowed)
            result = VCS_ZCODE_WORK_NODE_CAPABILITY_MISMATCH;
    }
    else if (result == VCS_ZCODE_WORK_NODE_OK && capacity_retry) {
        struct vcs_zcode_work_capability_v1 effective =
            zcode_work_node_effective_capability_internal(node, peer_at);
        if (!vcs_zcode_work_capability_allows(&effective, request, now))
            result = VCS_ZCODE_WORK_NODE_CAPABILITY_MISMATCH;
    }
    else if (result == VCS_ZCODE_WORK_NODE_OK)
        result = VCS_ZCODE_WORK_NODE_REPLAY;
    return result;
}

static struct work_track *work_submit_track(
    struct vcs_zcode_work_node *node, int64_t now,
    struct work_track *existing, bool capacity_retry,
    enum vcs_zcode_work_node_result result)
{
    if (result != VCS_ZCODE_WORK_NODE_OK) return NULL;
    return capacity_retry ? existing : work_add_track(node, now);
}

static enum vcs_zcode_work_node_result work_submit_enqueue(
    struct vcs_zcode_work_node *node, uint64_t peer, int peer_at,
    const struct vcs_zcode_work_request_v1 *request,
    struct work_track *track)
{
    struct vcs_zcode_work_swarm_message message = {
        .type = VCS_ZCODE_WORK_SWARM_REQUEST, .body.request = *request,
    };
    if (!zcode_work_queue_frame_internal(node, peer, &message))
        return VCS_ZCODE_WORK_NODE_FULL;
    work_supersede_lost_binding(node, request);
    memset(track, 0, sizeof(*track));
    track->used = true; track->peer = peer; track->request = *request;
    memcpy(track->worker_signer,
           node->peers[peer_at].capability.signer_pubkey, 32);
    track->worker_capability_expires =
        node->peers[peer_at].capability.expires_unix;
    return VCS_ZCODE_WORK_NODE_OK;
}

enum vcs_zcode_work_node_result vcs_zcode_work_node_submit(
    struct vcs_zcode_work_node *node, uint64_t peer,
    const struct vcs_zcode_work_request_v1 *request, int64_t now)
{
    if (!node || !request || !vcs_zcode_work_request_verify(request))
        return VCS_ZCODE_WORK_NODE_MALFORMED;
    pthread_mutex_lock(&node->lock);
    int peer_at = work_peer_slot(node, peer);
    enum vcs_zcode_work_node_result result =
        work_submit_peer_result(node, peer_at, now);
    struct work_track *existing = peer_at >= 0
        ? zcode_work_find_track_internal(node, peer, request->request_id, false) : NULL;
    bool capacity_retry = existing && existing->finished &&
        existing->admission_disposition == VCS_ZCODE_WORK_ADMISSION_BUSY &&
        node->peers[peer_at].capability.expires_unix >
            existing->worker_capability_expires;
    bool expired_cross_peer_retry = !existing && peer_at >= 0 &&
        work_has_expired_outbound_binding(node, request);
    result = work_submit_capability(node, peer_at, request, now, existing,
                                    capacity_retry, expired_cross_peer_retry,
                                    result);
    struct work_track *track =
        work_submit_track(node, now, existing, capacity_retry, result);
    if (result == VCS_ZCODE_WORK_NODE_OK && !track)
        result = VCS_ZCODE_WORK_NODE_FULL;
    if (result == VCS_ZCODE_WORK_NODE_OK)
        result = work_submit_enqueue(node, peer, peer_at, request, track);
    pthread_mutex_unlock(&node->lock);
    return result;
}

enum vcs_zcode_work_node_result vcs_zcode_work_node_cancel(
    struct vcs_zcode_work_node *node, uint64_t peer,
    const struct vcs_zcode_work_cancel_v1 *cancel)
{
    if (!node || !cancel || !vcs_zcode_work_cancel_verify(cancel))
        return VCS_ZCODE_WORK_NODE_MALFORMED;
    pthread_mutex_lock(&node->lock);
    struct work_track *track = zcode_work_find_track_internal(node, peer, cancel->request_id,
                                                false);
    enum vcs_zcode_work_node_result result = VCS_ZCODE_WORK_NODE_OK;
    if (!track) result = VCS_ZCODE_WORK_NODE_UNREQUESTED;
    else if (track->cancelled || track->finished)
        result = VCS_ZCODE_WORK_NODE_REPLAY;
    else if (memcmp(track->request.task_root, cancel->task_root, 32) != 0 ||
             memcmp(track->request.requester_pubkey,
                    cancel->requester_pubkey, 32) != 0)
        result = VCS_ZCODE_WORK_NODE_BINDING;
    if (result == VCS_ZCODE_WORK_NODE_OK) {
        struct vcs_zcode_work_swarm_message message = {
            .type = VCS_ZCODE_WORK_SWARM_CANCEL, .body.cancel = *cancel,
        };
        if (!zcode_work_queue_frame_internal(node, peer, &message))
            result = VCS_ZCODE_WORK_NODE_FULL;
        else {
            track->cancelled = true;
        }
    }
    pthread_mutex_unlock(&node->lock);
    return result;
}
static bool work_result_recipient(const struct work_track *origin,
                                  const struct work_track *candidate)
{
    return candidate->used && candidate->inbound &&
        candidate->worker_slot == origin->worker_slot &&
        candidate->receiver_admitted && !candidate->finished &&
        !candidate->cancelled && !candidate->expired;
}
static void work_result_count_set(size_t *out, size_t count)
{
    if (out) *out = count;
}
enum vcs_zcode_work_node_result zcode_work_result_precheck_internal(
    const struct vcs_zcode_work_node *node,
    const struct work_track *track,
    const struct vcs_zcode_work_result_v1 *result_row)
{
    if (!node->has_local_capability)
        return VCS_ZCODE_WORK_NODE_NOT_LOCAL_WORKER;
    if (!track) return VCS_ZCODE_WORK_NODE_UNREQUESTED;
    if (track->expired)
        return VCS_ZCODE_WORK_NODE_LEASE_EXPIRED;
    if (track->finished)
        return VCS_ZCODE_WORK_NODE_REPLAY;
    if (!track->receiver_admitted)
        return VCS_ZCODE_WORK_NODE_BINDING;
    if (track->worker_slot >=
            sizeof(node->slots) / sizeof(node->slots[0]) ||
        !node->slots[track->worker_slot].used ||
        node->slots[track->worker_slot].generation !=
            track->lease_generation)
        return VCS_ZCODE_WORK_NODE_LEASE_EXPIRED;
    if (!vcs_zcode_work_result_verify(
            &track->request, result_row,
            node->local_capability.signer_pubkey))
        return VCS_ZCODE_WORK_NODE_BINDING;
    return VCS_ZCODE_WORK_NODE_OK;
}

static size_t work_result_recipient_count(
    const struct vcs_zcode_work_node *node,
    const struct work_track *track)
{
    size_t recipients = 0;
    for (size_t i = 0;
         i < sizeof(node->tracks) / sizeof(node->tracks[0]); i++) {
        const struct work_track *candidate = &node->tracks[i];
        if (work_result_recipient(track, candidate))
            recipients++;
    }
    return recipients;
}

static enum vcs_zcode_work_node_result work_result_fanout(
    struct vcs_zcode_work_node *node, const struct work_track *track,
    const struct vcs_zcode_work_result_v1 *result_row, size_t recipients)
{
    if (recipients == 0)
        return VCS_ZCODE_WORK_NODE_REPLAY;
    if (node->outbound_count + recipients >
            VCS_ZCODE_WORK_NODE_MAX_OUTBOUND)
        return VCS_ZCODE_WORK_NODE_FULL;
    for (size_t i = 0;
         i < sizeof(node->tracks) / sizeof(node->tracks[0]); i++) {
        struct work_track *recipient = &node->tracks[i];
        if (!work_result_recipient(track, recipient))
            continue;
        struct vcs_zcode_work_swarm_message message = {
            .type = VCS_ZCODE_WORK_SWARM_RESULT,
            .body.result = *result_row,
        };
        message.body.result.request_id = recipient->request.request_id;
        if (!vcs_zcode_work_result_verify(
                &recipient->request, &message.body.result,
                node->local_capability.signer_pubkey) ||
            !zcode_work_queue_frame_internal(node, recipient->peer, &message))
            return VCS_ZCODE_WORK_NODE_BINDING;
        recipient->finished = true;
        recipient->has_result = true;
        recipient->result = message.body.result;
        recipient->result_last_queued = 0;
    }
    return VCS_ZCODE_WORK_NODE_OK;
}

enum vcs_zcode_work_node_result vcs_zcode_work_node_publish_result(
    struct vcs_zcode_work_node *node, uint64_t peer,
    const struct vcs_zcode_work_result_v1 *result_row, size_t *result_requests_queued)
{
    work_result_count_set(result_requests_queued, 0);
    if (!node || !result_row) return VCS_ZCODE_WORK_NODE_MALFORMED;
    if (result_row->receipt.work_kind == VCS_ZCODE_WORK_REVIEW)
        return VCS_ZCODE_WORK_NODE_BINDING;
    pthread_mutex_lock(&node->lock);
    struct work_track *track = zcode_work_find_track_internal(
        node, peer, result_row->request_id, true);
    enum vcs_zcode_work_node_result result =
        zcode_work_result_precheck_internal(node, track, result_row);
    if (result == VCS_ZCODE_WORK_NODE_OK) {
        size_t recipients = work_result_recipient_count(node, track);
        result = work_result_fanout(node, track, result_row, recipients);
        if (result == VCS_ZCODE_WORK_NODE_OK) {
            work_result_count_set(result_requests_queued, recipients);
            memset(&node->slots[track->worker_slot], 0,
                   sizeof(node->slots[track->worker_slot]));
        }
    }
    pthread_mutex_unlock(&node->lock);
    return result;
}
size_t vcs_zcode_work_node_requeue_results(
    struct vcs_zcode_work_node *node, int64_t now)
{
    if (!node || now < 0) return 0;
    pthread_mutex_lock(&node->lock);
    size_t queued = 0;
    for (size_t i = 0;
         i < sizeof(node->tracks) / sizeof(node->tracks[0]); i++) {
        struct work_track *track = &node->tracks[i];
        if (!track->used || !track->inbound || !track->finished ||
            !track->has_result || track->cancelled ||
            now >= track->request.deadline_unix)
            continue;
        /* The initial publish already queued one frame. Stamp it without
         * creating an immediate duplicate, then retry every five seconds.
         * A missing session does not consume the retry interval. */
        if (track->result_last_queued == 0) {
            track->result_last_queued = now;
            continue;
        }
        if (now - track->result_last_queued < 5 ||
            work_peer_slot(node, track->peer) < 0)
            continue;
        struct vcs_zcode_work_swarm_message message = {
            .type = VCS_ZCODE_WORK_SWARM_RESULT,
            .body.result = track->result,
        };
        if (track->has_review_result) {
            message.type = VCS_ZCODE_WORK_SWARM_REVIEW_RESULT;
            message.body.review_result = track->review_result;
        }
        if (!zcode_work_queue_frame_internal(node, track->peer, &message)) continue;
        track->result_last_queued = now;
        queued++;
    }
    pthread_mutex_unlock(&node->lock);
    return queued;
}

enum vcs_zcode_work_node_result vcs_zcode_work_node_publish_progress(
    struct vcs_zcode_work_node *node, uint64_t peer,
    const struct vcs_zcode_work_progress_v1 *progress)
{
    if (!node || !progress) return VCS_ZCODE_WORK_NODE_MALFORMED;
    pthread_mutex_lock(&node->lock);
    struct work_track *track = zcode_work_find_track_internal(
        node, peer, progress->request_id, true);
    enum vcs_zcode_work_node_result result = VCS_ZCODE_WORK_NODE_OK;
    if (!node->has_local_capability)
        result = VCS_ZCODE_WORK_NODE_NOT_LOCAL_WORKER;
    else if (!track) result = VCS_ZCODE_WORK_NODE_UNREQUESTED;
    else if (track->expired)
        result = VCS_ZCODE_WORK_NODE_LEASE_EXPIRED;
    else if (track->finished || track->cancelled)
        result = VCS_ZCODE_WORK_NODE_REPLAY;
    else if (!vcs_zcode_work_progress_verify_for_request(
                 &track->request, progress,
                 node->local_capability.signer_pubkey))
        result = VCS_ZCODE_WORK_NODE_BINDING;
    else if (progress->stage <= track->progress_stage)
        result = VCS_ZCODE_WORK_NODE_REPLAY;
    else if (progress->stage != track->progress_stage + 1u)
        result = VCS_ZCODE_WORK_NODE_BINDING;
    if (result == VCS_ZCODE_WORK_NODE_OK) {
        struct vcs_zcode_work_swarm_message message = {
            .type = VCS_ZCODE_WORK_SWARM_PROGRESS,
            .body.progress = *progress,
        };
        if (!zcode_work_queue_frame_internal(node, peer, &message))
            result = VCS_ZCODE_WORK_NODE_FULL;
        else
            track->progress_stage = progress->stage;
    }
    pthread_mutex_unlock(&node->lock);
    return result;
}

static enum vcs_zcode_work_node_result work_handle_capability(
    struct vcs_zcode_work_node *node, int peer_at,
    const struct vcs_zcode_work_capability_v1 *capability, int64_t now)
{
    if (capability->expires_unix <= now)
        return VCS_ZCODE_WORK_NODE_CAPABILITY_STALE;
    bool newer = !node->peers[peer_at].has_capability ||
        capability->expires_unix >
            node->peers[peer_at].capability.expires_unix;
    node->peers[peer_at].capability = *capability;
    node->peers[peer_at].has_capability = true;
    /* Only a strictly newer signed capability supersedes an earlier signed
     * BUSY fact.  Replaying the pre-BUSY advertisement after reconnect must
     * not make the same occupied worker eligible again.  Keep the canonical
     * advertisement unchanged; busy_observed is requester-local projection. */
    if (newer) node->peers[peer_at].busy_observed = false;
    return VCS_ZCODE_WORK_NODE_OK;
}

static bool work_replay_slot_current(const struct vcs_zcode_work_node *node,
                                     const struct work_track *track)
{
    return node->slots[track->worker_slot].used &&
           node->slots[track->worker_slot].generation == track->lease_generation;
}
static enum vcs_zcode_work_node_result work_replay_admission(
    struct vcs_zcode_work_node *node, uint64_t peer,
    const struct vcs_zcode_work_request_v1 *request,
    const struct work_track *existing)
{
    if (memcmp(existing->request.signature, request->signature, 64))
        return VCS_ZCODE_WORK_NODE_REPLAY;
    if (!existing->admission_sent && !existing->expired)
        return VCS_ZCODE_WORK_NODE_OK;
    if (existing->admission_disposition == VCS_ZCODE_WORK_ADMISSION_REFUSED)
        return work_queue_admission(
            node, peer, request, VCS_ZCODE_WORK_ADMISSION_REFUSED,
            VCS_ZCODE_WORK_ADMISSION_REASON_POLICY, UINT16_MAX, 0, 0, NULL)
                ? VCS_ZCODE_WORK_NODE_OK : VCS_ZCODE_WORK_NODE_FULL;
    if (existing->finished || existing->cancelled) return VCS_ZCODE_WORK_NODE_OK;
    if (!work_replay_slot_current(node, existing))
        return VCS_ZCODE_WORK_NODE_OK;
    return work_queue_admission(
        node, peer, request,
        existing->expired ? VCS_ZCODE_WORK_ADMISSION_REFUSED
                          : existing->admission_disposition,
        existing->expired ? VCS_ZCODE_WORK_ADMISSION_REASON_CAPACITY
                          : VCS_ZCODE_WORK_ADMISSION_REASON_NONE,
        existing->expired ? UINT16_MAX : existing->worker_slot,
        existing->expired ? 0 : existing->lease_generation,
        existing->expired ? 0
                          : node->slots[existing->worker_slot].deadline_unix, NULL)
            ? VCS_ZCODE_WORK_NODE_OK : VCS_ZCODE_WORK_NODE_FULL;
}
static bool work_attachment_fits(const struct work_slot *slot,
                                 const struct vcs_zcode_work_request_v1 *request)
{
    return request->work_kind == VCS_ZCODE_WORK_BUILD &&
           request->deadline_unix <= slot->deadline_unix;
}
static enum vcs_zcode_work_node_result work_request_admission_result(
    struct vcs_zcode_work_node *node, uint64_t peer,
    const struct vcs_zcode_work_request_v1 *request,
    uint8_t disposition, uint8_t reason)
{
    return work_queue_admission(
        node, peer, request, disposition, reason, UINT16_MAX, 0, 0, NULL)
            ? VCS_ZCODE_WORK_NODE_OK : VCS_ZCODE_WORK_NODE_FULL;
}

static enum vcs_zcode_work_node_result work_request_grant(
    struct vcs_zcode_work_node *node, uint64_t peer,
    const struct vcs_zcode_work_request_v1 *request, int action_slot,
    bool attached, struct work_track *track)
{
    struct work_slot *slot = &node->slots[action_slot];
    if (!attached) {
        node->next_lease_generation++;
        if (node->next_lease_generation == 0) node->next_lease_generation++;
        memset(slot, 0, sizeof(*slot));
        slot->used = true;
        slot->generation = node->next_lease_generation;
        slot->deadline_unix = request->deadline_unix;
        slot->binding = *request;
    }
    uint8_t disposition = attached ? VCS_ZCODE_WORK_ADMISSION_ATTACHED
                                   : VCS_ZCODE_WORK_ADMISSION_GRANTED;
    memset(track, 0, sizeof(*track));
    track->used = true;
    track->inbound = true;
    track->peer = peer;
    track->request = *request;
    track->worker_slot = (uint16_t)action_slot;
    track->lease_generation = slot->generation;
    track->admission_disposition = disposition;
    /* Every requester receives its own canonical context/running projection.
     * The downstream build_fabric_plan/submit boundary is idempotent on the
     * exact action root, so ATTACHED creates no second physical execution. */
    size_t event = (node->request_pos + node->request_count) %
                   VCS_ZCODE_WORK_NODE_MAX_REQUESTS;
    node->requests[event].peer = peer;
    node->requests[event].request = *request;
    node->request_count++;
    return VCS_ZCODE_WORK_NODE_OK;
}

static enum vcs_zcode_work_node_result work_handle_request(
    struct vcs_zcode_work_node *node, uint64_t peer,
    const struct vcs_zcode_work_request_v1 *request, int64_t now)
{
    if (!node->has_local_capability || !node->has_local_signer)
        return VCS_ZCODE_WORK_NODE_NOT_LOCAL_WORKER;
    if (!vcs_zcode_work_capability_matches(&node->local_capability, request, now)) {
        return work_request_admission_result(
            node, peer, request, VCS_ZCODE_WORK_ADMISSION_REFUSED,
            VCS_ZCODE_WORK_ADMISSION_REASON_POLICY);
    }
    struct work_track *existing = zcode_work_find_track_internal(
        node, peer, request->request_id, true);
    if (existing) return work_replay_admission(node, peer, request, existing);
    int action_slot = work_find_action_slot(node, request->action_root);
    if (action_slot >= 0 &&
        !vcs_zcode_work_same_action_binding(&node->slots[action_slot].binding, request)) {
        return work_request_admission_result(
            node, peer, request, VCS_ZCODE_WORK_ADMISSION_REFUSED,
            VCS_ZCODE_WORK_ADMISSION_REASON_BINDING);
    }
    if (action_slot >= 0 &&
        !work_attachment_fits(&node->slots[action_slot], request))
        return work_request_admission_result(
            node, peer, request, VCS_ZCODE_WORK_ADMISSION_BUSY,
            VCS_ZCODE_WORK_ADMISSION_REASON_NO_SLOT);
    bool attached = action_slot >= 0;
    if (!attached) action_slot = work_find_free_slot(node);
    if (action_slot < 0) {
        return work_request_admission_result(
            node, peer, request, VCS_ZCODE_WORK_ADMISSION_BUSY,
            VCS_ZCODE_WORK_ADMISSION_REASON_NO_SLOT);
    }
    if (node->request_count >= VCS_ZCODE_WORK_NODE_MAX_REQUESTS)
        return work_request_admission_result(
            node, peer, request, VCS_ZCODE_WORK_ADMISSION_REFUSED,
            VCS_ZCODE_WORK_ADMISSION_REASON_CAPACITY);

    struct work_track *track = work_add_track(node, now);
    if (!track)
        return work_request_admission_result(
            node, peer, request, VCS_ZCODE_WORK_ADMISSION_REFUSED,
            VCS_ZCODE_WORK_ADMISSION_REASON_CAPACITY);
    return work_request_grant(node, peer, request, action_slot, attached,
                              track);
}

static enum vcs_zcode_work_node_result work_handle_cancel(
    struct vcs_zcode_work_node *node, uint64_t peer,
    const struct vcs_zcode_work_cancel_v1 *cancel)
{
    struct work_track *track = zcode_work_find_track_internal(node, peer, cancel->request_id,
                                                true);
    if (!track) return VCS_ZCODE_WORK_NODE_UNREQUESTED;
    if (track->cancelled || track->finished)
        return VCS_ZCODE_WORK_NODE_REPLAY;
    if (memcmp(track->request.task_root, cancel->task_root, 32) != 0 ||
        memcmp(track->request.requester_pubkey,
               cancel->requester_pubkey, 32) != 0)
        return VCS_ZCODE_WORK_NODE_BINDING;
    track->cancelled = true;
    uint16_t worker_slot = track->worker_slot;
    if (!work_slot_has_active_track(node, worker_slot)) {
        if (node->cancel_count >= VCS_ZCODE_WORK_NODE_MAX_REQUESTS) {
            track->cancelled = false;
            return VCS_ZCODE_WORK_NODE_FULL;
        }
        size_t event = (node->cancel_pos + node->cancel_count) %
                       VCS_ZCODE_WORK_NODE_MAX_REQUESTS;
        node->cancels[event].peer = peer;
        node->cancels[event].cancel = *cancel;
        node->cancel_count++;
        if (worker_slot < sizeof(node->slots) / sizeof(node->slots[0]))
            memset(&node->slots[worker_slot], 0,
                   sizeof(node->slots[worker_slot]));
    }
    work_remove_queued_request(node, peer, cancel->request_id);
    return VCS_ZCODE_WORK_NODE_OK;
}

enum vcs_zcode_work_node_result zcode_work_handle_result_internal(
    struct vcs_zcode_work_node *node, int peer_at, uint64_t peer,
    const struct vcs_zcode_work_result_v1 *result_row, int64_t now)
{
    struct work_track *track = zcode_work_find_track_internal(
        node, peer, result_row->request_id, false);
    if (!track) return VCS_ZCODE_WORK_NODE_UNREQUESTED;
    if (track->expired || now >= track->request.deadline_unix)
        return VCS_ZCODE_WORK_NODE_LEASE_EXPIRED;
    if (track->finished || track->cancelled) {
        if (track->finished && !track->cancelled && track->has_result &&
            vcs_zcode_work_result_verify(
                &track->request, result_row,
                track->worker_signer) &&
            vcs_zcode_work_same_result(&track->result, result_row))
            return VCS_ZCODE_WORK_NODE_OK;
        return VCS_ZCODE_WORK_NODE_REPLAY;
    }
    if (!node->peers[peer_at].has_capability ||
        now >= node->peers[peer_at].capability.expires_unix)
        return VCS_ZCODE_WORK_NODE_CAPABILITY_STALE;
    if (!vcs_zcode_work_result_verify(
            &track->request, result_row, track->worker_signer))
        return VCS_ZCODE_WORK_NODE_BINDING;
    if (node->result_count >= VCS_ZCODE_WORK_NODE_MAX_RESULTS)
        return VCS_ZCODE_WORK_NODE_FULL;
    size_t slot = (node->result_pos + node->result_count) %
                  VCS_ZCODE_WORK_NODE_MAX_RESULTS;
    node->results[slot].peer = peer;
    node->results[slot].result = *result_row;
    node->results[slot].has_review_result = false;
    node->result_count++;
    track->finished = true;
    track->has_result = true;
    track->result = *result_row;
    return VCS_ZCODE_WORK_NODE_OK;
}

static enum vcs_zcode_work_node_result work_replayed_admission_result(
    const struct work_track *track,
    const struct vcs_zcode_work_admission_v1 *admission)
{
    return track->admission_disposition == admission->disposition &&
           track->worker_slot == admission->slot &&
           track->lease_generation == admission->lease_generation
        ? VCS_ZCODE_WORK_NODE_OK : VCS_ZCODE_WORK_NODE_BINDING;
}

static enum vcs_zcode_work_node_result work_handle_admission(
    struct vcs_zcode_work_node *node, int peer_at, uint64_t peer,
    const struct vcs_zcode_work_admission_v1 *admission)
{
    struct work_track *track = zcode_work_find_track_internal(
        node, peer, admission->request_id, false);
    if (!track) return VCS_ZCODE_WORK_NODE_UNREQUESTED;
    if (!node->peers[peer_at].has_capability)
        return VCS_ZCODE_WORK_NODE_CAPABILITY_STALE;
    if (!vcs_zcode_work_admission_verify_for_request(
            &track->request, admission, track->worker_signer))
        return VCS_ZCODE_WORK_NODE_BINDING;
    bool late_refusal =
        (track->admission_disposition == VCS_ZCODE_WORK_ADMISSION_GRANTED ||
         track->admission_disposition == VCS_ZCODE_WORK_ADMISSION_ATTACHED) &&
        admission->disposition == VCS_ZCODE_WORK_ADMISSION_REFUSED &&
        !track->finished && !track->cancelled;
    if (track->admission_disposition != 0 && !late_refusal)
        return work_replayed_admission_result(track, admission);
    if (node->admission_count >= VCS_ZCODE_WORK_NODE_MAX_RESULTS)
        return VCS_ZCODE_WORK_NODE_FULL;
    size_t event = (node->admission_pos + node->admission_count) %
                   VCS_ZCODE_WORK_NODE_MAX_RESULTS;
    node->admissions[event].peer = peer;
    node->admissions[event].admission = *admission;
    node->admission_count++;
    track->admission_disposition = admission->disposition;
    track->worker_slot = admission->slot;
    track->lease_generation = admission->lease_generation;
    track->signed_admission = *admission;
    track->has_signed_admission = true;
    if (admission->disposition == VCS_ZCODE_WORK_ADMISSION_BUSY)
        node->peers[peer_at].busy_observed = true;
    if (admission->disposition == VCS_ZCODE_WORK_ADMISSION_BUSY ||
        admission->disposition == VCS_ZCODE_WORK_ADMISSION_REFUSED)
        track->finished = true;
    return VCS_ZCODE_WORK_NODE_OK;
}

static enum vcs_zcode_work_node_result work_handle_progress(
    struct vcs_zcode_work_node *node, int peer_at, uint64_t peer,
    const struct vcs_zcode_work_progress_v1 *progress, int64_t now)
{
    struct work_track *track = zcode_work_find_track_internal(
        node, peer, progress->request_id, false);
    if (!track) return VCS_ZCODE_WORK_NODE_UNREQUESTED;
    if (now >= track->request.deadline_unix)
        return VCS_ZCODE_WORK_NODE_LEASE_EXPIRED;
    if (track->finished || track->cancelled)
        return VCS_ZCODE_WORK_NODE_REPLAY;
    if (!node->peers[peer_at].has_capability ||
        now >= node->peers[peer_at].capability.expires_unix)
        return VCS_ZCODE_WORK_NODE_CAPABILITY_STALE;
    if (!vcs_zcode_work_progress_verify_for_request(
            &track->request, progress, track->worker_signer))
        return VCS_ZCODE_WORK_NODE_BINDING;
    if (progress->stage <= track->progress_stage)
        return VCS_ZCODE_WORK_NODE_REPLAY;
    if (progress->stage != track->progress_stage + 1u)
        return VCS_ZCODE_WORK_NODE_BINDING;
    if (node->progress_count >= VCS_ZCODE_WORK_NODE_MAX_RESULTS)
        return VCS_ZCODE_WORK_NODE_FULL;
    size_t slot = (node->progress_pos + node->progress_count) %
                  VCS_ZCODE_WORK_NODE_MAX_RESULTS;
    node->progresses[slot].peer = peer;
    node->progresses[slot].progress = *progress;
    node->progress_count++;
    track->progress_stage = progress->stage;
    return VCS_ZCODE_WORK_NODE_OK;
}

enum vcs_zcode_work_node_result vcs_zcode_work_node_handle_frame(
    struct vcs_zcode_work_node *node, uint64_t peer,
    const uint8_t *wire, size_t wire_len, int64_t now)
{
    if (!node || !wire || peer == 0 || now < 0)
        return VCS_ZCODE_WORK_NODE_MALFORMED;
    struct vcs_zcode_work_swarm_message message;
    if (!vcs_zcode_work_swarm_parse(wire, wire_len, &message))
        return VCS_ZCODE_WORK_NODE_MALFORMED;
    pthread_mutex_lock(&node->lock);
    int peer_at = work_peer_slot(node, peer);
    enum vcs_zcode_work_node_result result = VCS_ZCODE_WORK_NODE_OK;
    if (peer_at < 0) {
        result = VCS_ZCODE_WORK_NODE_UNKNOWN_PEER;
    } else if (message.type == VCS_ZCODE_WORK_SWARM_CAPABILITY) {
        result = work_handle_capability(node, peer_at,
                                        &message.body.capability, now);
    } else if (message.type == VCS_ZCODE_WORK_SWARM_REQUEST) {
        result = work_handle_request(node, peer, &message.body.request, now);
    } else if (message.type == VCS_ZCODE_WORK_SWARM_CANCEL) {
        result = work_handle_cancel(node, peer, &message.body.cancel);
    } else if (message.type == VCS_ZCODE_WORK_SWARM_RESULT) {
        result = message.body.result.receipt.work_kind == VCS_ZCODE_WORK_REVIEW
            ? VCS_ZCODE_WORK_NODE_BINDING
            : zcode_work_handle_result_internal(node, peer_at, peer,
                                                &message.body.result, now);
    } else if (message.type == VCS_ZCODE_WORK_SWARM_REVIEW_RESULT) {
        result = zcode_work_handle_review_result_internal(node, peer_at, peer,
                                             &message.body.review_result, now);
    } else if (message.type == VCS_ZCODE_WORK_SWARM_PROGRESS) {
        result = work_handle_progress(node, peer_at, peer,
                                      &message.body.progress, now);
    } else if (message.type == VCS_ZCODE_WORK_SWARM_ADMISSION) {
        result = work_handle_admission(node, peer_at, peer,
                                       &message.body.admission);
    } else {
        result = VCS_ZCODE_WORK_NODE_MALFORMED;
    }
    pthread_mutex_unlock(&node->lock);
    return result;
}

bool vcs_zcode_work_node_next_outbound(
    struct vcs_zcode_work_node *node, uint64_t peer_filter,
    uint64_t *peer_out, uint8_t out[VCS_ZCODE_WORK_SWARM_MAX_WIRE_BYTES],
    size_t *out_len)
{
    if (!node || !peer_out || !out || !out_len) return false;
    *peer_out = 0; *out_len = 0;
    pthread_mutex_lock(&node->lock);
    size_t found = node->outbound_count;
    for (size_t i = 0; i < node->outbound_count; i++) {
        size_t at = (node->outbound_pos + i) % VCS_ZCODE_WORK_NODE_MAX_OUTBOUND;
        if (!peer_filter || node->outbound[at].peer == peer_filter) {
            found = i; break;
        }
    }
    if (found == node->outbound_count) {
        pthread_mutex_unlock(&node->lock); return false;
    }
    size_t at = (node->outbound_pos + found) % VCS_ZCODE_WORK_NODE_MAX_OUTBOUND;
    struct work_frame selected = node->outbound[at];
    for (size_t i = found; i + 1u < node->outbound_count; i++) {
        size_t dst = (node->outbound_pos + i) % VCS_ZCODE_WORK_NODE_MAX_OUTBOUND;
        size_t src = (node->outbound_pos + i + 1u) % VCS_ZCODE_WORK_NODE_MAX_OUTBOUND;
        node->outbound[dst] = node->outbound[src];
    }
    node->outbound_count--;
    memcpy(out, selected.bytes, selected.len);
    *peer_out = selected.peer; *out_len = selected.len;
    pthread_mutex_unlock(&node->lock);
    return true;
}

#define WORK_DRAIN(name, field, type, max_count) \
bool name(struct vcs_zcode_work_node *node, uint64_t *peer_out, type *out) \
{ \
    if (!node || !peer_out || !out) return false; \
    pthread_mutex_lock(&node->lock); \
    if (node->field##_count == 0) { \
        pthread_mutex_unlock(&node->lock); return false; \
    } \
    *peer_out = node->field##s[node->field##_pos].peer; \
    *out = node->field##s[node->field##_pos].field; \
    node->field##_pos = (node->field##_pos + 1u) % (max_count); \
    node->field##_count--; \
    pthread_mutex_unlock(&node->lock); \
    return true; \
}

WORK_DRAIN(vcs_zcode_work_node_next_request, request,
           struct vcs_zcode_work_request_v1, VCS_ZCODE_WORK_NODE_MAX_REQUESTS)
WORK_DRAIN(vcs_zcode_work_node_next_cancel, cancel,
           struct vcs_zcode_work_cancel_v1, VCS_ZCODE_WORK_NODE_MAX_REQUESTS)
WORK_DRAIN(vcs_zcode_work_node_next_admission, admission,
           struct vcs_zcode_work_admission_v1,
           VCS_ZCODE_WORK_NODE_MAX_RESULTS)
bool vcs_zcode_work_node_next_progress(
    struct vcs_zcode_work_node *node, uint64_t *peer_out,
    struct vcs_zcode_work_progress_v1 *out)
{
    if (!node || !peer_out || !out) return false;
    pthread_mutex_lock(&node->lock);
    if (node->progress_count == 0) {
        pthread_mutex_unlock(&node->lock);
        return false;
    }
    *peer_out = node->progresses[node->progress_pos].peer;
    *out = node->progresses[node->progress_pos].progress;
    node->progress_pos = (node->progress_pos + 1u) %
                         VCS_ZCODE_WORK_NODE_MAX_RESULTS;
    node->progress_count--;
    pthread_mutex_unlock(&node->lock);
    return true;
}
#define WORK_PEEK(name, field, array, type) \
bool name(struct vcs_zcode_work_node *node, uint64_t *peer_out, type *out) \
{ \
    if (!node || !peer_out || !out) return false; \
    pthread_mutex_lock(&node->lock); \
    bool present = node->field##_count > 0; \
    if (present) { \
        *peer_out = node->array[node->field##_pos].peer; \
        *out = node->array[node->field##_pos].field; \
    } \
    pthread_mutex_unlock(&node->lock); \
    return present; \
}
WORK_PEEK(vcs_zcode_work_node_peek_request, request, requests,
          struct vcs_zcode_work_request_v1)
bool vcs_zcode_work_node_defer_request(
    struct vcs_zcode_work_node *node, uint64_t peer, uint64_t request_id)
{
    if (!node || !peer || !request_id) return false;
    pthread_mutex_lock(&node->lock);
    bool matches = node->request_count > 0 &&
        node->requests[node->request_pos].peer == peer &&
        node->requests[node->request_pos].request.request_id == request_id;
    if (matches && node->request_count > 1) {
        size_t tail = (node->request_pos + node->request_count) % VCS_ZCODE_WORK_NODE_MAX_REQUESTS;
        node->requests[tail] = node->requests[node->request_pos];
        node->request_pos = (node->request_pos + 1u) % VCS_ZCODE_WORK_NODE_MAX_REQUESTS;
    }
    pthread_mutex_unlock(&node->lock);
    return matches;
}
static struct work_slot *work_ready_slot(
    struct vcs_zcode_work_node *node, uint64_t peer,
    uint64_t request_id, int64_t now)
{
    struct work_track *track = zcode_work_find_track_internal(node, peer, request_id, true);
    if (!track || track->finished || track->cancelled || track->expired ||
        track->worker_slot >= sizeof(node->slots) / sizeof(node->slots[0]))
        return NULL;
    struct work_slot *slot = &node->slots[track->worker_slot];
    if (!slot->used || slot->generation != track->lease_generation ||
        now >= slot->deadline_unix || now >= track->request.deadline_unix ||
        !vcs_zcode_work_same_action_binding(&slot->binding, &track->request))
        return NULL;
    return slot;
}
bool vcs_zcode_work_node_mark_action_ready(
    struct vcs_zcode_work_node *node, uint64_t peer, uint64_t request_id,
    int64_t now, uint64_t context_bytes)
{
    if (!node || peer == 0 || request_id == 0 || now < 0) return false;
    pthread_mutex_lock(&node->lock);
    struct work_slot *slot = work_ready_slot(node, peer, request_id, now);
    struct work_track *track = zcode_work_find_track_internal(node, peer, request_id, true);
    if (slot && !track->admission_sent &&
        !work_queue_admission(
            node, peer, &track->request, track->admission_disposition,
            VCS_ZCODE_WORK_ADMISSION_REASON_NONE, track->worker_slot,
            slot->generation, slot->deadline_unix, &track->signed_admission))
        slot = NULL;
    if (slot) {
        track->admission_sent = true;
        track->has_signed_admission = true;
        if (!slot->action_ready) slot->context_bytes = context_bytes;
        slot->action_ready = true;
        track->receiver_admitted = true;
    }
    pthread_mutex_unlock(&node->lock);
    return slot != NULL;
}
static bool work_already_refused(const struct work_track *track)
{
    return track && track->admission_sent && track->finished &&
           track->admission_disposition == VCS_ZCODE_WORK_ADMISSION_REFUSED;
}
bool vcs_zcode_work_node_refuse_inbound(
    struct vcs_zcode_work_node *node, uint64_t peer, uint64_t request_id)
{
    if (!node || peer == 0 || request_id == 0) return false;
    pthread_mutex_lock(&node->lock);
    struct work_track *track = zcode_work_find_track_internal(node, peer, request_id, true);
    bool refused = false;
    if (work_already_refused(track))
        refused = true;
    else if (track && !track->receiver_admitted && !track->finished &&
        !track->cancelled &&
        work_queue_admission(
            node, peer, &track->request, VCS_ZCODE_WORK_ADMISSION_REFUSED,
            VCS_ZCODE_WORK_ADMISSION_REASON_POLICY, UINT16_MAX, 0, 0, NULL)) {
        track->admission_disposition = VCS_ZCODE_WORK_ADMISSION_REFUSED;
        track->admission_sent = true;
        track->finished = true;
        uint16_t slot = track->worker_slot;
        if (!work_slot_has_active_track(node, slot) &&
            slot < sizeof(node->slots) / sizeof(node->slots[0]) &&
            node->slots[slot].generation == track->lease_generation)
            memset(&node->slots[slot], 0, sizeof(node->slots[slot]));
        refused = true;
    }
    pthread_mutex_unlock(&node->lock);
    return refused;
}
bool vcs_zcode_work_node_action_ready(
    struct vcs_zcode_work_node *node, uint64_t peer, uint64_t request_id,
    int64_t now, uint64_t *context_bytes)
{
    if (!node || peer == 0 || request_id == 0 || now < 0) return false;
    pthread_mutex_lock(&node->lock);
    struct work_slot *slot = work_ready_slot(node, peer, request_id, now);
    bool ready = slot && slot->action_ready;
    if (ready && context_bytes) *context_bytes = slot->context_bytes;
    pthread_mutex_unlock(&node->lock);
    return ready;
}
size_t vcs_zcode_work_node_inbound_requests(
    struct vcs_zcode_work_node *node, uint64_t *peers,
    struct vcs_zcode_work_request_v1 *requests, size_t max)
{
    if (!node || !peers || !requests || max == 0) return 0;
    pthread_mutex_lock(&node->lock);
    size_t count = 0;
    for (size_t i = 0;
         i < sizeof(node->tracks) / sizeof(node->tracks[0]) && count < max;
         i++) {
        const struct work_track *track = &node->tracks[i];
        if (!track->used || !track->inbound || !track->receiver_admitted ||
            track->finished ||
            track->cancelled)
            continue;
        peers[count] = track->peer;
        requests[count] = track->request;
        count++;
    }
    pthread_mutex_unlock(&node->lock);
    return count;
}

bool vcs_zcode_work_node_inbound_request(
    struct vcs_zcode_work_node *node, uint64_t peer, uint64_t request_id,
    struct vcs_zcode_work_request_v1 *out, bool *cancelled)
{
    if (!node || !out || peer == 0 || request_id == 0) return false;
    pthread_mutex_lock(&node->lock);
    struct work_track *track = zcode_work_find_track_internal(node, peer, request_id, true);
    bool present = track != NULL;
    if (present) {
        *out = track->request;
        if (cancelled) *cancelled = track->cancelled;
    }
    pthread_mutex_unlock(&node->lock);
    return present;
}
bool vcs_zcode_work_node_cancel_still_current(
    struct vcs_zcode_work_node *node, uint64_t peer, uint64_t request_id,
    const uint8_t action_root[32])
{
    if (!node || !peer || !request_id || !action_root) return false;
    pthread_mutex_lock(&node->lock);
    const struct work_track *track = zcode_work_find_track_internal(
        node, peer, request_id, true);
    bool current = track && track->inbound && track->cancelled &&
        memcmp(track->request.action_root, action_root, 32) == 0;
    if (current) {
        int slot_at = work_find_action_slot(node, action_root);
        /* A newer lease or live subscriber supersedes the old cancellation. */
        if (slot_at >= 0 &&
            (node->slots[slot_at].generation != track->lease_generation ||
             work_slot_has_active_track(node, (uint16_t)slot_at)))
            current = false;
    }
    pthread_mutex_unlock(&node->lock);
    return current;
}
bool vcs_zcode_work_node_outbound_request(
    struct vcs_zcode_work_node *node, uint64_t peer, uint64_t request_id,
    struct vcs_zcode_work_request_v1 *out)
{
    if (!node || !out || peer == 0 || request_id == 0) return false;
    pthread_mutex_lock(&node->lock);
    struct work_track *track = zcode_work_find_track_internal(node, peer, request_id, false);
    bool present = track != NULL;
    if (present) *out = track->request;
    pthread_mutex_unlock(&node->lock);
    return present;
}
