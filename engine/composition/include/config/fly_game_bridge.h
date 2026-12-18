/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * Purpose: Node-side translation between local Flyover records and a paired match. */
#ifndef ZCL_CONFIG_FLY_GAME_BRIDGE_H
#define ZCL_CONFIG_FLY_GAME_BRIDGE_H

#include "config/boot_mesh_game.h"
#include "config/fly_route_switch.h"

/* Owner-local records. The app keeps the other end of this wire contract.
 * Header: version:u8, kind:u8, payload length:u16le, epoch:u32le, tick:u32le.
 * v0 HELLO and its STATUS reply negotiate v1 before any gameplay request. */
enum {
    FLY_BRIDGE_VERSION = 1,
    FLY_BRIDGE_MATCH_VERSION = 2,
    FLY_BRIDGE_HEADER = 12,
    FLY_BRIDGE_PAYLOAD = 1 + MESH_GAME_AIRSHIPS_MAX * MESH_GAME_POSE_BYTES,
    FLY_BRIDGE_RECORD = FLY_BRIDGE_HEADER + FLY_BRIDGE_PAYLOAD,
    FLY_BRIDGE_INBOX = 4,
};

enum fly_bridge_kind {
    FLY_BRIDGE_HELLO = 1, FLY_BRIDGE_JOIN, FLY_BRIDGE_ROSTER,
    FLY_BRIDGE_INPUT, FLY_BRIDGE_CHECKPOINT, FLY_BRIDGE_STATUS,
    FLY_BRIDGE_LEAVE, FLY_BRIDGE_POSE,
    FLY_BRIDGE_REMOTE_INPUT, FLY_BRIDGE_SNAPSHOT, FLY_BRIDGE_FINAL,
};

enum fly_bridge_status {
    FLY_BRIDGE_OK, FLY_BRIDGE_OFFLINE, FLY_BRIDGE_DISCONNECTED,
    FLY_BRIDGE_PEER_REFUSED, FLY_BRIDGE_FULL, FLY_BRIDGE_VERSION_REFUSED,
    FLY_BRIDGE_TOO_LARGE, FLY_BRIDGE_INVALID, FLY_BRIDGE_WRONG_EPOCH,
    FLY_BRIDGE_BUSY, FLY_BRIDGE_STALE, FLY_BRIDGE_LEFT,
    FLY_BRIDGE_CONTENT_MISMATCH, FLY_BRIDGE_RESULT_MISMATCH,
};

struct fly_bridge_record {
    size_t len;
    uint8_t bytes[FLY_BRIDGE_RECORD];
};

struct fly_bridge_final {
    uint32_t tick;
    uint8_t body[16]; /* red:u32le, blue:u32le, digest:u64le */
    bool present;
};

/* Caller-owned, one serialized instance per authorized match. Owner admits
 * exactly one local pilot on this node. The app supplies no peer or slot IDs.
 * The owner pins the borrowed link and ends the match on revocation. */
struct fly_game_bridge {
    struct fly_game_link *link;
    uint64_t handle;
    uint32_t epoch, seed, input_tick, pose_tick;
    uint8_t slot, host_slot, pose_limit, count;
    bool negotiated, joined, have_input, have_pose, overflow;
    enum fly_bridge_status ended;
    struct fly_bridge_record inbox[FLY_BRIDGE_INBOX];
    uint8_t version;
    uint32_t content, remote_content, remote_seed, remote_next;
    uint8_t remote_role;
    bool requested, remote_ready, final_ack, confirmed;
    struct znetplay_input_bundle inputs;
    struct fly_bridge_record snapshot;
    struct fly_bridge_final local_final, remote_final;
    struct fly_route_switch routes;
    bool request_direct;
};

/* Initialize fresh storage from the owner's admitted match and explicit pilot
 * grant. The match event must come from the paired control path. The node
 * owner selects the same nonzero epoch, host and revision at both ends. */
bool fly_game_bridge_open(struct fly_game_bridge *bridge,
    const struct mesh_game_event *match, struct fly_game_link *link,
    uint32_t epoch, uint8_t slot, uint8_t host_slot);

/* Both paired owners must opt into the route envelope before v2 negotiation.
 * The direct session is borrowed until the owner retires the bridge. The
 * request defaults to false and takes effect on fly_game_bridge_tick. */
bool fly_game_bridge_enable_routes(struct fly_game_bridge *bridge,
    struct fly_direct_session *direct);
void fly_game_bridge_request_direct(struct fly_game_bridge *bridge, bool requested);
struct fly_route_switch_status fly_game_bridge_route_status(const struct fly_game_bridge *bridge);

/* Call only from the admitted private IPC connection. The reply is committed
 * as a whole, including named refusals. Input status is local enqueue/send
 * status. STATUS requests drain ordered results, then report current state. */
void fly_game_bridge_exchange(struct fly_game_bridge *bridge,
    const uint8_t *request, size_t len, struct fly_bridge_record *reply);

/* End the local connection. A v1 grant can be reattached. A v2 bridge
 * belongs to this epoch and keeps its link during final drain. */
void fly_game_bridge_disconnect(struct fly_game_bridge *bridge);

/* Node-only updates. A matching terminal event releases the pilot immediately.
 * Adjacent queued poses are replaced by newer poses, keeping ordered results
 * in arrival order. After overflow, producers are refused until the client
 * drains the accepted results and observes FULL. */
enum fly_bridge_status fly_game_bridge_observe(struct fly_game_bridge *bridge,
    const struct mesh_game_event *event);
enum fly_bridge_status fly_game_bridge_checkpoint(struct fly_game_bridge *bridge,
    uint32_t tick, uint64_t hash);

struct fly_bridge_ipc {
    /* Read one record, returning 0 on EOF or -1 on failure. Write one record
     * atomically. The owner supplies the private Unix SOCK_SEQPACKET carrier. */
    int (*read)(void *ctx, uint8_t *bytes, size_t capacity);
    bool (*write)(void *ctx, const uint8_t *bytes, size_t len);
    void *ctx;
};

/* Service one readable request. False means revoke and close the carrier.
 * The owner creates the pair and passes only its app endpoint to the child. */
bool fly_game_bridge_serve(struct fly_game_bridge *bridge, const struct fly_bridge_ipc *ipc);

/* Apply route changes on the owner's game cadence and keep exchanging the
 * authenticated final until the paired owner retires the match, even after
 * the local app has displayed its result or closed the descriptor. */
void fly_game_bridge_tick(struct fly_game_bridge *bridge);

#endif
