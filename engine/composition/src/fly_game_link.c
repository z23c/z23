/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * Bind paired Flyover inputs to GameLink over the node owner's datagram path. */
#include "config/fly_game_link.h"

#include "base/bytes.h"
#include "base/cleanse.h"

static enum fly_game_link_status fly_game_link_result(enum gamelink_status status)
{
    switch (status) {
    case GAMELINK_OK: return FLY_GAME_LINK_OK;
    case GAMELINK_ARGUMENT: return FLY_GAME_LINK_ARGUMENT;
    case GAMELINK_CLOSED: return FLY_GAME_LINK_CLOSED;
    case GAMELINK_EPOCH_REUSED: return FLY_GAME_LINK_EPOCH_REUSED;
    case GAMELINK_TOO_LARGE: return FLY_GAME_LINK_TOO_LARGE;
    case GAMELINK_POLICY_REFUSED: return FLY_GAME_LINK_POLICY_REFUSED;
    case GAMELINK_RATE: return FLY_GAME_LINK_RATE;
    default: return FLY_GAME_LINK_TRANSPORT_FAILED;
    }
}

static int fly_game_link_write(void *ctx, const uint8_t addr[4], uint16_t port,
                               const void *data, size_t len)
{
    struct fly_game_link *channel = ctx;
    const struct fly_game_link_owner *owner = &channel->owner;
    int result = GAMELINK_NET_EMSGSIZE;
    if (len <= owner->udp_payload_limit(owner->ctx, addr, port))
        result = owner->net.send(owner->net.ctx, addr, port, data, len);
    channel->send_too_large = result == GAMELINK_NET_EMSGSIZE;
    return result;
}

static int fly_game_link_read(void *ctx, void *data, size_t cap,
                              uint8_t addr[4], uint16_t *port)
{
    const struct fly_game_link *channel = ctx;
    const struct fly_game_link_owner *owner = &channel->owner;
    return owner->net.recv(owner->net.ctx, data, cap, addr, port);
}

static bool fly_game_link_handoff_valid(const struct fly_game_link_handoff *handoff)
{
    return handoff->key_epoch && handoff->peer_port &&
           !zcl_bytes_all_zero(handoff->peer_addr, sizeof handoff->peer_addr) &&
           !zcl_bytes_all_zero(handoff->material, sizeof handoff->material) &&
           (handoff->role == FLY_GAME_LINK_HOST ||
            handoff->role == FLY_GAME_LINK_JOINER);
}

enum fly_game_link_status fly_game_link_open(
    struct fly_game_link *channel, const struct fly_game_link_owner *owner)
{
    if (!channel)
        return FLY_GAME_LINK_ARGUMENT;
    if (channel->link.open)
        return FLY_GAME_LINK_IN_USE;
    if (!owner || !owner->handoff)
        return FLY_GAME_LINK_PAIRING_UNAVAILABLE;
    if (!owner->udp_payload_limit || !owner->net.send || !owner->net.recv ||
        !owner->clock)
        return FLY_GAME_LINK_ARGUMENT;

    struct fly_game_link_handoff handoff = {0};
    if (!owner->handoff(owner->ctx, &handoff) || !fly_game_link_handoff_valid(&handoff)) {
        memory_cleanse(&handoff, sizeof handoff);
        return FLY_GAME_LINK_PAIRING_UNAVAILABLE;
    }

    channel->owner = *owner;
    const struct gamelink_ops ops = {
        .send = fly_game_link_write,
        .recv = fly_game_link_read,
        .ctx = channel,
    };
    const struct gamelink_config config = {
        .profile = GAMELINK_PROFILE_SHAKE256_V2,
        .key_epoch = handoff.key_epoch,
    };
    enum gamelink_status result = gamelink_open_ops_config(
        &channel->link, handoff.material, sizeof handoff.material,
        handoff.role == FLY_GAME_LINK_HOST, handoff.peer_addr, handoff.peer_port,
        &ops, owner->clock, &config);
    memory_cleanse(&handoff, sizeof handoff);
    if (result != GAMELINK_OK)
        fly_game_link_close(channel);
    return fly_game_link_result(result);
}

void fly_game_link_close(struct fly_game_link *channel)
{
    if (!channel)
        return;
    if (channel->link.open)
        gamelink_close(&channel->link);
    channel->owner = (struct fly_game_link_owner){0};
}

static size_t fly_game_link_input_limit(const struct fly_game_link *channel)
{
    /* The fixed v2 UDP ceiling minus the current plaintext ceiling gives
     * the actual outgoing header and tag cost, including current ACK ranges. */
    size_t ceiling = channel->link.config.udp_ceiling;
    size_t overhead = ceiling - gamelink_max_payload(&channel->link);
    size_t path = channel->owner.udp_payload_limit(channel->owner.ctx,
        channel->link.peer_addr, channel->link.peer_port);
    if (path > ceiling)
        path = ceiling;
    return path > overhead ? path - overhead : 0;
}

enum fly_game_link_status fly_game_link_send_input(
    struct fly_game_link *channel, const struct znetplay_input_bundle *input)
{
    if (!channel || !input)
        return FLY_GAME_LINK_ARGUMENT;
    if (!channel->link.open)
        return FLY_GAME_LINK_CLOSED;

    uint8_t packet[ZNETPLAY_INPUT_BUNDLE_MAX_BYTES];
    size_t len;
    if (znetplay_input_bundle_encode(input, packet, sizeof packet, &len) != ZNETPLAY_OK)
        return FLY_GAME_LINK_ARGUMENT;
    if (len > fly_game_link_input_limit(channel))
        return FLY_GAME_LINK_TOO_LARGE;
    channel->send_too_large = false;
    enum gamelink_status result = gamelink_send(&channel->link, packet, len, NULL);
    if (result == GAMELINK_SEND_FAILED && channel->send_too_large)
        return FLY_GAME_LINK_TOO_LARGE;
    return fly_game_link_result(result);
}

struct fly_game_link_receive {
    fly_game_link_input_fn deliver;
    void *ctx;
};

static void fly_game_link_receive_input(void *user, uint64_t seq,
                                        const uint8_t *packet, size_t len)
{
    (void)seq;
    const struct fly_game_link_receive *receive = user;
    struct znetplay_input_bundle input;
    if (znetplay_input_bundle_decode(packet, len, &input) == ZNETPLAY_OK)
        receive->deliver(receive->ctx, &input);
}

enum fly_game_link_status fly_game_link_poll(
    struct fly_game_link *channel, fly_game_link_input_fn deliver, void *ctx)
{
    if (!channel || !deliver)
        return FLY_GAME_LINK_ARGUMENT;
    if (!channel->link.open)
        return FLY_GAME_LINK_CLOSED;
    struct fly_game_link_receive receive = {.deliver = deliver, .ctx = ctx};
    (void)gamelink_poll(&channel->link, fly_game_link_receive_input, &receive);
    return channel->link.open ? FLY_GAME_LINK_OK : FLY_GAME_LINK_CLOSED;
}
