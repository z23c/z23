/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * Node-private handoff and input channel for paired Flyover peers. */
#ifndef ZCL_CONFIG_FLY_GAME_LINK_H
#define ZCL_CONFIG_FLY_GAME_LINK_H

#include "gamelink/gamelink.h"
#include "znetplay/znetplay.h"

enum fly_game_link_status {
    FLY_GAME_LINK_OK,
    FLY_GAME_LINK_ARGUMENT,
    FLY_GAME_LINK_PAIRING_UNAVAILABLE,
    FLY_GAME_LINK_CLOSED,
    FLY_GAME_LINK_IN_USE,
    FLY_GAME_LINK_EPOCH_REUSED,
    FLY_GAME_LINK_TOO_LARGE,
    FLY_GAME_LINK_POLICY_REFUSED,
    FLY_GAME_LINK_RATE,
    FLY_GAME_LINK_TRANSPORT_FAILED,
};

enum fly_game_link_role {
    FLY_GAME_LINK_HOST = 1,
    FLY_GAME_LINK_JOINER,
};

/* Node-private handoff from the owner of a consenting paired session. Both
 * nodes agree on the epoch and use opposite roles. The owner is responsible
 * for durable epoch freshness, as required by GameLink v2. */
struct fly_game_link_handoff {
    uint8_t material[GAMELINK_MATERIAL_BYTES];
    uint64_t key_epoch;
    enum fly_game_link_role role;
    uint8_t peer_addr[4];
    uint16_t peer_port;
};

struct fly_game_link_owner {
    /* Return true only for an authorized gameplay handoff. The adapter wipes
     * the temporary result even on refusal. */
    bool (*handoff)(void *ctx, struct fly_game_link_handoff *out);
    /* Current outgoing UDP payload budget to this endpoint, excluding IP/UDP
     * headers. Zero means no usable path. GameLink may rebind the peer. */
    size_t (*udp_payload_limit)(void *ctx, const uint8_t addr[4], uint16_t port);
    void *ctx;
    struct gamelink_ops net;
    const clock_iface_t *clock;
};

/* Node-owned, zero-initialized storage, pinned until close. The owner
 * serializes calls and closes on pairing loss or revocation before releasing
 * the borrowed clock, path context or datagram seam. Callbacks do not reenter. */
struct fly_game_link {
    struct gamelink link;
    struct fly_game_link_owner owner;
    bool send_too_large;
};

/* OK means local transport initialization only. Match admission is owned by
 * the paired control path. A missing handoff leaves the channel closed. */
enum fly_game_link_status fly_game_link_open(
    struct fly_game_link *channel, const struct fly_game_link_owner *owner);
void fly_game_link_close(struct fly_game_link *channel);

/* Send the existing znetplay input wire format, without an extra envelope. */
enum fly_game_link_status fly_game_link_send_input(
    struct fly_game_link *channel, const struct znetplay_input_bundle *input);

typedef void (*fly_game_link_input_fn)(void *ctx,
                                      const struct znetplay_input_bundle *input);

/* Deliver only authenticated, decodable bundles. The input is borrowed
 * during the callback and is subject to the game owner's slot/tick admission. */
enum fly_game_link_status fly_game_link_poll(
    struct fly_game_link *channel, fly_game_link_input_fn deliver, void *ctx);

#endif
