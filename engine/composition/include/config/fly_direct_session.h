/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * Node-owned optional direct transport for an authenticated Flyover match. */
#ifndef ZCL_CONFIG_FLY_DIRECT_SESSION_H
#define ZCL_CONFIG_FLY_DIRECT_SESSION_H

#include "config/fly_route_policy.h"

#define FLY_DIRECT_MAX_ATTEMPTS 2u

/* One attempt, shared by the two peers. The owner transfers each handoff
 * once and erases its source copy. Each retry needs fresh key material and
 * an agreed, unique attempt id. The deadline uses the local monotonic clock. */
struct fly_direct_handoff {
    uint8_t attempt_id[DIRECTLINK_OFFER_SESSION_BYTES];
    uint8_t handshake_secret[DIRECTLINK_CHANNEL_HANDSHAKE_MAX];
    size_t handshake_len;
    uint8_t pairing_secret[DIRECTLINK_CHANNEL_SECRET_BYTES];
    uint8_t local_id[32];
    uint8_t peer_id[32];
    enum directlink_scope scope;
    struct directlink_policy local_policy, peer_policy;
    struct directlink_candidate candidate[DIRECTLINK_OFFER_CANDIDATES_MAX];
    uint8_t candidate_count;
    int64_t deadline_ms;
};

struct fly_direct_session_owner {
    void *ctx;
    /* Fresh node settings and authenticated peer policy for this match.
     * Return a zero snapshot when the match has ended. */
    void (*read)(void *ctx, uint64_t match, struct fly_route_match *out,
                 struct directlink_policy *peer_policy, unsigned *available);
    /* NULL attempt requests the next initiator handoff. The responder
     * requests the exact id from the authenticated offer. Make its handoff
     * available before delivering that offer to ingress. Return false if
     * unavailable. The session cleanses out even when the callback fails. */
    bool (*handoff)(void *ctx, uint64_t match, const uint8_t *attempt_id,
                    struct fly_direct_handoff *out);
    /* Frame and queue a whole offer on this match's authenticated paired
     * mesh_stream. The bytes are borrowed for this call. */
    bool (*transmit_offer)(void *ctx, uint64_t match, const uint8_t peer_id[32],
                           const uint8_t *bytes, size_t len);
    struct gamelink_ops net;
    const clock_iface_t *clock;
};

struct fly_direct_session_status {
    struct fly_route_status_record route;
    uint64_t route_changes;
    uint64_t continuity_breaks; /* transitions from a usable route to disconnected */
};

/* Private node storage. Initialize once per match, pin in place and serialize
 * calls, including incoming stream offers. Callbacks must not reenter.
 * Close before releasing any borrowed platform or callback state. */
struct fly_direct_session {
    struct fly_direct_session_owner owner;
    uint64_t match;
    bool initiator, requested;
    unsigned attempts;
    struct fly_direct_handoff handoff;
    struct directlink_offer remote_offer;
    struct directlink_replay replay;
    struct directlink_channel channel;
    struct fly_direct_session_status status;
    struct fly_route_match snapshot;
    struct directlink_policy peer_policy;
    unsigned available;
    enum directlink_path path;
    struct directlink_peer bound_peer;
    uint8_t last_attempt[DIRECTLINK_OFFER_SESSION_BYTES];
    int64_t deadline_ms, received_ms, last_now_ms;
    bool waiting, have_offer;
};

bool fly_direct_session_init(struct fly_direct_session *session,
    const struct fly_direct_session_owner *owner, uint64_t match, bool initiator);

/* Run step and poll on the node's event loop during setup and play. Step
 * exchanges offers and arms the channel. Poll pumps confirmation, input and
 * liveness. The caller keeps the approved route available and uses it when
 * selected. */
struct fly_direct_session_status fly_direct_session_step(
    struct fly_direct_session *session, bool request_direct);
struct fly_direct_session_status fly_direct_session_status(
    const struct fly_direct_session *session);

/* Ingress exclusively from the paired stream for this match. Supply the
 * stream's authenticated peer id. Local and peer consent are checked again. */
enum directlink_status fly_direct_session_on_offer(struct fly_direct_session *session,
    const uint8_t peer_id[32], const uint8_t *bytes, size_t len);

/* The node can use the updated route status for fallback on NOT_OPEN.
 * Poll delivers only confirmed payloads, including any that arrive in the
 * same turn as confirmation. */
enum directlink_channel_status fly_direct_session_send(
    struct fly_direct_session *session, const uint8_t *payload, size_t len);
size_t fly_direct_session_poll(struct fly_direct_session *session,
    directlink_channel_recv_fn receive, void *user);

/* Close is terminal for this match. To withdraw immediately, call step with
 * request_direct=false or refresh after the node changes its consent. */
void fly_direct_session_close(struct fly_direct_session *session);

#endif
