/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * Purpose: Admit local Flyover pilots, forward inputs and queue match results. */
#include "config/fly_game_bridge.h"

#include "codec/cursor.h"

#include <string.h>

enum {
    SIM_REVISION = 1, PILOT_SLOTS = 2, STEP_HZ = 60,
    HOST_ROLE = 1, JOIN_ROLE = 2, BRIDGE_SNAPSHOT_MAX = 1200,
};

struct bridge_request {
    uint8_t version, kind;
    uint16_t len;
    uint32_t epoch, tick;
    struct zcl_codec_reader body;
};

static void bridge_record(struct fly_bridge_record *out, uint8_t version,
    uint8_t kind, uint32_t epoch, uint32_t tick, const uint8_t *body, uint16_t len)
{
    struct zcl_codec_writer w;
    zcl_codec_writer_init(&w, out->bytes, sizeof out->bytes);
    zcl_codec_write_u8(&w, version);
    zcl_codec_write_u8(&w, kind);
    zcl_codec_write_u16le(&w, len);
    zcl_codec_write_u32le(&w, epoch);
    zcl_codec_write_u32le(&w, tick);
    zcl_codec_write_bytes(&w, body, len);
    out->len = 0;
    (void)zcl_codec_writer_finish(&w, &out->len);
}

static enum fly_bridge_status bridge_parse(const uint8_t *in, size_t len,
    struct bridge_request *req)
{
    if (len > FLY_BRIDGE_RECORD)
        return FLY_BRIDGE_TOO_LARGE;
    if (!in || len < FLY_BRIDGE_HEADER)
        return FLY_BRIDGE_INVALID;

    zcl_codec_reader_init(&req->body, in, len);
    (void)zcl_codec_read_u8(&req->body, &req->version);
    (void)zcl_codec_read_u8(&req->body, &req->kind);
    (void)zcl_codec_read_u16le(&req->body, &req->len);
    (void)zcl_codec_read_u32le(&req->body, &req->epoch);
    (void)zcl_codec_read_u32le(&req->body, &req->tick);
    if (req->len > FLY_BRIDGE_PAYLOAD)
        return FLY_BRIDGE_TOO_LARGE;
    return req->len == len - FLY_BRIDGE_HEADER ? FLY_BRIDGE_OK : FLY_BRIDGE_INVALID;
}

static bool bridge_match_valid(const struct mesh_game_event *match)
{
    if (!match || !match->handle || match->transport_end != MESH_STREAM_OK ||
        match->refusal != MESH_GAME_OK || match->frame.kind != MESH_GAME_KIND_MATCH_OPEN)
        return false;

    const struct mesh_game_match_open *setup = &match->frame.body.match_open;
    return setup->seed <= UINT32_MAX && setup->airships &&
           setup->airships <= MESH_GAME_AIRSHIPS_MAX;
}

bool fly_game_bridge_open(struct fly_game_bridge *b,
    const struct mesh_game_event *match, struct fly_game_link *link,
    uint32_t epoch, uint8_t slot, uint8_t host_slot)
{
    if (!b || !link || !link->link.open || !epoch ||
        slot >= PILOT_SLOTS || host_slot >= PILOT_SLOTS ||
        link->link.initiator != (slot == host_slot) || !bridge_match_valid(match))
        return false;

    const struct mesh_game_match_open *setup = &match->frame.body.match_open;
    *b = (struct fly_game_bridge){
        .link = link, .handle = match->handle, .epoch = epoch,
        .seed = (uint32_t)setup->seed, .slot = slot, .host_slot = host_slot,
        .pose_limit = setup->airships,
    };
    return true;
}

bool fly_game_bridge_enable_routes(struct fly_game_bridge *b, struct fly_direct_session *direct)
{
    return b && !b->negotiated && !b->requested && !b->ended && !b->routes.direct &&
        fly_route_switch_init(&b->routes, b->link, direct, b->handle, b->epoch,
                              FLY_BRIDGE_HEADER + ZNETPLAY_INPUT_BUNDLE_MAX_BYTES);
}

void fly_game_bridge_request_direct(struct fly_game_bridge *b, bool requested)
{
    b->request_direct = requested;
}

struct fly_route_switch_status fly_game_bridge_route_status(const struct fly_game_bridge *b)
{
    return b->routes.status;
}

static enum fly_bridge_status bridge_end(struct fly_game_bridge *b,
    enum fly_bridge_status status)
{
    b->ended = status;
    b->joined = false;
    if (b->routes.direct)
        fly_route_switch_stall(&b->routes, false);
    return status;
}

/* Keep the input high-water mark for the match, including across a reconnect. */
static enum fly_bridge_status bridge_input(struct fly_game_bridge *b,
    struct bridge_request *req)
{
    uint64_t actions;
    if (req->len != sizeof actions || !zcl_codec_read_u64le(&req->body, &actions))
        return FLY_BRIDGE_INVALID;
    if (!b->joined)
        return FLY_BRIDGE_DISCONNECTED;
    if (b->have_input && req->tick <= b->input_tick)
        return FLY_BRIDGE_STALE;

    const struct znetplay_input_bundle input = {
        .count = 1, .inputs = {{.tick = req->tick, .input = actions}},
    };
    switch (fly_game_link_send_input(b->link, &input)) {
    case FLY_GAME_LINK_OK:
        b->have_input = true;
        b->input_tick = req->tick;
        return FLY_BRIDGE_OK;
    case FLY_GAME_LINK_TOO_LARGE: return FLY_BRIDGE_TOO_LARGE;
    case FLY_GAME_LINK_RATE: return FLY_BRIDGE_FULL;
    case FLY_GAME_LINK_POLICY_REFUSED: return bridge_end(b, FLY_BRIDGE_PEER_REFUSED);
    case FLY_GAME_LINK_CLOSED: return bridge_end(b, FLY_BRIDGE_DISCONNECTED);
    default: return FLY_BRIDGE_FULL;
    }
}

static enum fly_bridge_status bridge_roster(struct fly_game_bridge *b,
    struct fly_bridge_record *reply)
{
    if (b->joined)
        return FLY_BRIDGE_BUSY;

    /* revision:u32le, seed:u32le, Hz, active slot count, host, local slot */
    uint8_t roster[12];
    struct zcl_codec_writer w;
    zcl_codec_writer_init(&w, roster, sizeof roster);
    zcl_codec_write_u32le(&w, SIM_REVISION);
    zcl_codec_write_u32le(&w, b->seed);
    zcl_codec_write_u8(&w, STEP_HZ);
    zcl_codec_write_u8(&w, PILOT_SLOTS);
    zcl_codec_write_u8(&w, b->host_slot);
    zcl_codec_write_u8(&w, b->slot);
    bridge_record(reply, b->version, FLY_BRIDGE_ROSTER, b->epoch,
                  b->have_input ? b->input_tick + 1u : 0, roster, sizeof roster);
    b->joined = true;
    return FLY_BRIDGE_OK;
}

static enum fly_bridge_status bridge_poll(struct fly_game_bridge *b,
    const struct bridge_request *req, struct fly_bridge_record *reply)
{
    if (req->len || req->epoch || req->tick)
        return FLY_BRIDGE_INVALID;
    if (b->count) {
        *reply = b->inbox[0];
        --b->count;
        memmove(b->inbox, b->inbox + 1, b->count * sizeof b->inbox[0]);
        return FLY_BRIDGE_OK;
    }
    if (b->overflow) {
        b->overflow = false;
        return FLY_BRIDGE_FULL;
    }
    if (b->ended)
        return b->ended;
    if (!b->link)
        return FLY_BRIDGE_OFFLINE;
    if (!b->link->link.open)
        return bridge_end(b, FLY_BRIDGE_DISCONNECTED);
    return b->joined ? FLY_BRIDGE_OK : FLY_BRIDGE_DISCONNECTED;
}

static enum fly_bridge_status bridge_command(struct fly_game_bridge *b,
    struct bridge_request *req, struct fly_bridge_record *reply)
{
    if (req->version != b->version || !b->negotiated)
        return FLY_BRIDGE_VERSION_REFUSED;
    if (req->kind == FLY_BRIDGE_STATUS)
        return bridge_poll(b, req, reply);
    if (b->ended)
        return b->ended;
    if (!b->link)
        return FLY_BRIDGE_OFFLINE;
    if (!b->link->link.open)
        return bridge_end(b, FLY_BRIDGE_DISCONNECTED);
    if (req->kind == FLY_BRIDGE_JOIN)
        return (req->len | req->epoch | req->tick) ? FLY_BRIDGE_INVALID : bridge_roster(b, reply);
    if (req->epoch != b->epoch)
        return FLY_BRIDGE_WRONG_EPOCH;
    if (req->kind == FLY_BRIDGE_INPUT && req->tick != UINT32_MAX)
        return bridge_input(b, req);
    if (req->kind != FLY_BRIDGE_LEAVE || (req->len | req->tick))
        return FLY_BRIDGE_INVALID;
    if (!b->joined)
        return FLY_BRIDGE_DISCONNECTED;
    b->joined = false;
    b->count = 0;
    b->overflow = false;
    return FLY_BRIDGE_LEFT;
}

static enum fly_bridge_status bridge_hello(struct fly_game_bridge *b,
    struct bridge_request *req)
{
    uint8_t offered;
    if (req->len != 1 || req->epoch || req->tick ||
        !zcl_codec_read_u8(&req->body, &offered))
        return FLY_BRIDGE_INVALID;
    if (offered != FLY_BRIDGE_VERSION && offered != FLY_BRIDGE_MATCH_VERSION)
        return FLY_BRIDGE_VERSION_REFUSED;
    if (b->version && b->version != offered)
        return FLY_BRIDGE_VERSION_REFUSED;
    b->version = offered;
    b->negotiated = true;
    return FLY_BRIDGE_OK;
}

static struct fly_bridge_record *bridge_reserve(struct fly_game_bridge *b,
    uint8_t kind)
{
    if (b->overflow)
        return NULL;
    if (kind == FLY_BRIDGE_POSE && b->count &&
        b->inbox[b->count - 1u].bytes[1] == FLY_BRIDGE_POSE)
        return &b->inbox[b->count - 1u];
    if (b->count == FLY_BRIDGE_INBOX) {
        b->overflow = true;
        return NULL;
    }
    return &b->inbox[b->count++];
}

static enum fly_bridge_status bridge_pose(struct fly_game_bridge *b,
    const struct mesh_game_match_state *pose)
{
    if (!b->joined)
        return FLY_BRIDGE_DISCONNECTED;
    if (pose->airships > b->pose_limit)
        return FLY_BRIDGE_INVALID;
    if (b->have_pose && pose->tick <= b->pose_tick)
        return FLY_BRIDGE_STALE;
    struct fly_bridge_record *record = bridge_reserve(b, FLY_BRIDGE_POSE);
    if (!record)
        return FLY_BRIDGE_FULL;

    uint8_t body[FLY_BRIDGE_PAYLOAD];
    uint16_t bytes = (uint16_t)(pose->airships * MESH_GAME_POSE_BYTES);
    body[0] = pose->airships;
    memcpy(body + 1, pose->poses, bytes);
    bridge_record(record, FLY_BRIDGE_VERSION, FLY_BRIDGE_POSE, b->epoch,
                  pose->tick, body, (uint16_t)(bytes + 1u));
    b->have_pose = true;
    b->pose_tick = pose->tick;
    return FLY_BRIDGE_OK;
}

enum fly_bridge_status fly_game_bridge_observe(struct fly_game_bridge *b,
    const struct mesh_game_event *event)
{
    if (!b->handle || event->handle != b->handle)
        return FLY_BRIDGE_INVALID;
    if (b->ended)
        return b->ended;
    if (event->transport_end == MESH_STREAM_ENDED_SESSION_LOST ||
        event->transport_end == MESH_STREAM_ENDED_IDLE ||
        event->transport_end == MESH_STREAM_ENDED_SHUTDOWN)
        return bridge_end(b, FLY_BRIDGE_DISCONNECTED);
    if (event->refusal != MESH_GAME_OK)
        return bridge_end(b, FLY_BRIDGE_PEER_REFUSED);
    if (event->transport_end == MESH_STREAM_OK && b->version != FLY_BRIDGE_MATCH_VERSION &&
        event->frame.kind == MESH_GAME_KIND_MATCH_STATE)
        return bridge_pose(b, &event->frame.body.match_state);
    if (event->frame.kind == MESH_GAME_KIND_MATCH_CLOSE ||
        event->transport_end == MESH_STREAM_CLOSED_BY_SERVICE)
        return bridge_end(b, FLY_BRIDGE_LEFT);
    if (event->transport_end != MESH_STREAM_OK)
        return bridge_end(b, FLY_BRIDGE_PEER_REFUSED);
    return FLY_BRIDGE_INVALID;
}

enum fly_bridge_status fly_game_bridge_checkpoint(struct fly_game_bridge *b,
    uint32_t tick, uint64_t hash)
{
    if (b->version == FLY_BRIDGE_MATCH_VERSION) return FLY_BRIDGE_INVALID;
    if (!b->joined)
        return FLY_BRIDGE_DISCONNECTED;
    struct fly_bridge_record *record = bridge_reserve(b, FLY_BRIDGE_CHECKPOINT);
    if (!record)
        return FLY_BRIDGE_FULL;
    uint8_t body[8];
    struct zcl_codec_writer w;
    zcl_codec_writer_init(&w, body, sizeof body);
    zcl_codec_write_u64le(&w, hash);
    bridge_record(record, FLY_BRIDGE_VERSION, FLY_BRIDGE_CHECKPOINT, b->epoch,
                  tick, body, sizeof body);
    return FLY_BRIDGE_OK;
}

/* v2 carries these records inside the already paired GameLink. The link
 * instance binds the source pilot; no sender-selected slot is decoded. */
static enum gamelink_status bridge_send(struct fly_game_bridge *b,
    uint8_t kind, uint32_t tick, const uint8_t *body, size_t len)
{
    struct fly_bridge_record packet;
    bridge_record(&packet, FLY_BRIDGE_MATCH_VERSION, kind, b->epoch, tick,
                  body, (uint16_t)len);
    if (b->routes.direct)
        return fly_route_switch_send(&b->routes, packet.bytes, packet.len);
    return gamelink_send(&b->link->link, packet.bytes, packet.len, NULL);
}

static enum fly_bridge_status bridge_abort(struct fly_game_bridge *b,
    enum fly_bridge_status status)
{
    if (b->requested && b->link->link.open && !b->confirmed) {
        uint8_t body = (uint8_t)status;
        (void)bridge_send(b, FLY_BRIDGE_LEAVE, 0, &body, 1);
    }
    return bridge_end(b, status);
}

void fly_game_bridge_disconnect(struct fly_game_bridge *b)
{
    if (b->version == FLY_BRIDGE_MATCH_VERSION && !b->ended && !b->confirmed)
        (void)bridge_abort(b, FLY_BRIDGE_DISCONNECTED);
    b->negotiated = false;
    b->joined = false;
    b->count = 0;
    b->overflow = false;
}

static uint8_t bridge_role(const struct fly_game_bridge *b)
{
    return b->slot == b->host_slot ? HOST_ROLE : JOIN_ROLE;
}

static void bridge_peer_join(struct fly_game_bridge *b, struct bridge_request *req)
{
    if (req->len != 9 || req->tick || (b->routes.direct && b->remote_ready)) return;
    (void)zcl_codec_read_u8(&req->body, &b->remote_role);
    (void)zcl_codec_read_u32le(&req->body, &b->remote_content);
    (void)zcl_codec_read_u32le(&req->body, &b->remote_seed);
    b->remote_ready = true;
}

static void bridge_peer_input(struct fly_game_bridge *b, struct bridge_request *req)
{
    struct znetplay_input_bundle input;
    const uint8_t *packet = req->body.buffer + FLY_BRIDGE_HEADER;
    if (znetplay_input_bundle_decode(packet, req->len, &input) != ZNETPLAY_OK)
        return;
    for (unsigned i = 0; i < input.count; ++i) {
        const struct znetplay_tick_input *sample = &input.inputs[i];
        uint32_t latest = b->have_input ? b->input_tick + 1u : 0;
        if (sample->tick != b->remote_next || sample->tick > latest)
            continue;
        if (b->count == FLY_BRIDGE_INBOX) return;
        uint8_t body[8];
        struct zcl_codec_writer w;
        zcl_codec_writer_init(&w, body, sizeof body);
        zcl_codec_write_u64le(&w, sample->input);
        bridge_record(&b->inbox[b->count++], b->version, FLY_BRIDGE_REMOTE_INPUT,
                      b->epoch, sample->tick, body, sizeof body);
        ++b->remote_next;
    }
}

static void bridge_peer_final(struct fly_game_bridge *b, struct bridge_request *req)
{
    struct fly_bridge_final final = {.tick = req->tick, .present = true};
    uint8_t ack;
    if (req->len != 17 || !zcl_codec_read_u8(&req->body, &ack) || ack > 1 ||
        !zcl_codec_read_bytes(&req->body, final.body, sizeof final.body))
        return;
    if (b->routes.direct && b->remote_final.present &&
        (b->remote_final.tick != final.tick ||
         memcmp(b->remote_final.body, final.body, sizeof final.body)))
        return;
    b->remote_final = final;
    b->final_ack |= ack != 0;
}

static void bridge_peer_snapshot(struct fly_game_bridge *b, const struct bridge_request *req)
{
    if (bridge_role(b) != JOIN_ROLE || !req->len || req->len > BRIDGE_SNAPSHOT_MAX ||
        (b->have_pose && req->tick <= b->pose_tick)) return;
    bridge_record(&b->snapshot, b->version, req->kind, b->epoch, req->tick,
                  req->body.buffer + FLY_BRIDGE_HEADER, req->len);
    b->have_pose = true;
    b->pose_tick = req->tick;
}

static void bridge_peer_leave(struct fly_game_bridge *b, const struct bridge_request *req)
{
    if (req->len != 1) return;
    uint8_t reason = req->body.buffer[FLY_BRIDGE_HEADER];
    if (reason != FLY_BRIDGE_CONTENT_MISMATCH && reason != FLY_BRIDGE_RESULT_MISMATCH)
        reason = FLY_BRIDGE_DISCONNECTED;
    (void)bridge_end(b, (enum fly_bridge_status)reason);
}

static void bridge_route_receive(void *ctx, const uint8_t *bytes, size_t len)
{
    struct fly_game_bridge *b = ctx;
    struct bridge_request req = {0};
    if (b->ended || b->confirmed ||
        bridge_parse(bytes, len, &req) != FLY_BRIDGE_OK ||
        req.version != FLY_BRIDGE_MATCH_VERSION || req.epoch != b->epoch)
        return;
    switch (req.kind) {
    case FLY_BRIDGE_JOIN: bridge_peer_join(b, &req); break;
    case FLY_BRIDGE_INPUT: bridge_peer_input(b, &req); break;
    case FLY_BRIDGE_FINAL: bridge_peer_final(b, &req); break;
    case FLY_BRIDGE_SNAPSHOT: bridge_peer_snapshot(b, &req); break;
    case FLY_BRIDGE_LEAVE: bridge_peer_leave(b, &req); break;
    default: break;
    }
}

static void bridge_peer_receive(void *ctx, uint64_t seq, const uint8_t *bytes, size_t len)
{
    (void)seq;
    bridge_route_receive(ctx, bytes, len);
}

static void bridge_announce(struct fly_game_bridge *b)
{
    uint8_t body[9];
    struct zcl_codec_writer w;
    zcl_codec_writer_init(&w, body, sizeof body);
    zcl_codec_write_u8(&w, bridge_role(b));
    zcl_codec_write_u32le(&w, b->content);
    zcl_codec_write_u32le(&w, b->seed);
    (void)bridge_send(b, FLY_BRIDGE_JOIN, 0, body, sizeof body);
}

static void bridge_repeat_inputs(struct fly_game_bridge *b)
{
    uint8_t bytes[ZNETPLAY_INPUT_BUNDLE_MAX_BYTES];
    size_t len = 0;
    if (b->have_input && znetplay_input_bundle_encode(&b->inputs, bytes, sizeof bytes, &len)
            == ZNETPLAY_OK)
        (void)bridge_send(b, FLY_BRIDGE_INPUT, b->input_tick, bytes, len);
}

static enum fly_bridge_status bridge_repeat_final(struct fly_game_bridge *b)
{
    const struct fly_bridge_final *ours = &b->local_final;
    const struct fly_bridge_final *theirs = &b->remote_final;
    if (!ours->present) return FLY_BRIDGE_OK;
    if (theirs->present && (theirs->tick != ours->tick ||
        memcmp(theirs->body, ours->body, sizeof ours->body)))
        return bridge_abort(b, FLY_BRIDGE_RESULT_MISMATCH);

    uint8_t body[17] = {theirs->present};
    memcpy(body + 1, ours->body, sizeof ours->body);
    enum gamelink_status sent = bridge_send(b, FLY_BRIDGE_FINAL, ours->tick, body, sizeof body);
    if (sent == GAMELINK_OK && b->final_ack) b->confirmed = true;
    return FLY_BRIDGE_OK;
}

static enum fly_bridge_status bridge_repeat_match(struct fly_game_bridge *b)
{
    if (b->ended) return b->ended;
    if (b->remote_ready && (b->remote_role == bridge_role(b) ||
        b->remote_role < HOST_ROLE || b->remote_role > JOIN_ROLE ||
        b->remote_seed != b->seed || b->remote_content != b->content))
        return bridge_abort(b, FLY_BRIDGE_CONTENT_MISMATCH);
    if (!b->remote_next) bridge_announce(b);
    if (!b->remote_final.present) bridge_repeat_inputs(b);
    return bridge_repeat_final(b);
}

static enum fly_bridge_status bridge_pump_match(struct fly_game_bridge *b)
{
    if (b->ended) return b->ended;
    if (!b->link || !b->link->link.open)
        return bridge_end(b, FLY_BRIDGE_DISCONNECTED);
    if (!b->requested) return FLY_BRIDGE_OK;
    if (b->routes.direct)
        fly_route_switch_poll(&b->routes, bridge_route_receive, b);
    else
        (void)gamelink_poll(&b->link->link, bridge_peer_receive, b);
    enum fly_bridge_status status = bridge_repeat_match(b);
    if (b->routes.direct) {
        bool waiting = (b->have_input && b->remote_next <= b->input_tick) ||
                       (b->local_final.present && !b->confirmed);
        fly_route_switch_stall(&b->routes, !b->ended && waiting);
    }
    return status;
}

void fly_game_bridge_tick(struct fly_game_bridge *b)
{
    if (b->routes.direct && b->version == FLY_BRIDGE_MATCH_VERSION) {
        bool active = (b->joined || b->local_final.present) && !b->ended;
        fly_route_switch_boundary(&b->routes, active && b->request_direct,
                                  bridge_route_receive, b);
        (void)bridge_pump_match(b);
        return;
    }
    if (b->version == FLY_BRIDGE_MATCH_VERSION && b->local_final.present)
        (void)bridge_pump_match(b);
}

static enum fly_bridge_status bridge_join_match(struct fly_game_bridge *b,
    struct bridge_request *req, struct fly_bridge_record *reply)
{
    uint8_t role;
    uint32_t content;
    if (req->epoch || req->tick || req->len != 5 ||
        !zcl_codec_read_u8(&req->body, &role) || !zcl_codec_read_u32le(&req->body, &content) ||
        !content)
        return FLY_BRIDGE_INVALID;
    if (role != bridge_role(b)) return FLY_BRIDGE_PEER_REFUSED;
    if (b->requested && b->content != content) return FLY_BRIDGE_CONTENT_MISMATCH;
    b->requested = true;
    b->content = content;
    enum fly_bridge_status status = bridge_pump_match(b);
    if (status != FLY_BRIDGE_OK) return status;
    if (!b->remote_ready) return FLY_BRIDGE_BUSY;
    return bridge_roster(b, reply);
}

static enum fly_bridge_status bridge_match_input(struct fly_game_bridge *b,
    struct bridge_request *req)
{
    uint64_t actions;
    if (req->len != 8 || !zcl_codec_read_u64le(&req->body, &actions))
        return FLY_BRIDGE_INVALID;
    uint32_t next = b->have_input ? b->input_tick + 1u : 0;
    if (req->tick != next || req->tick == UINT32_MAX || b->local_final.present)
        return FLY_BRIDGE_STALE;
    struct znetplay_input_bundle *bundle = &b->inputs;
    if (bundle->count == ZNETPLAY_INPUT_BUNDLE_MAX) {
        --bundle->count;
        memmove(bundle->inputs, bundle->inputs + 1, bundle->count * sizeof bundle->inputs[0]);
    }
    bundle->inputs[bundle->count++] = (struct znetplay_tick_input){req->tick, actions};
    b->have_input = true;
    b->input_tick = req->tick;
    return bridge_pump_match(b);
}

static enum fly_bridge_status bridge_match_final(struct fly_game_bridge *b,
    struct bridge_request *req)
{
    if (req->len != sizeof b->local_final.body || !b->have_input ||
        req->tick != b->input_tick || b->remote_next <= req->tick ||
        b->local_final.present)
        return FLY_BRIDGE_INVALID;
    b->local_final.present = true;
    b->local_final.tick = req->tick;
    (void)zcl_codec_read_bytes(&req->body, b->local_final.body, sizeof b->local_final.body);
    return bridge_pump_match(b);
}

static enum fly_bridge_status bridge_match_poll(struct fly_game_bridge *b,
    const struct bridge_request *req, struct fly_bridge_record *reply)
{
    if (!b->confirmed) {
        enum fly_bridge_status status = bridge_pump_match(b);
        if (status != FLY_BRIDGE_OK) return status;
    }
    enum fly_bridge_status status = bridge_poll(b, req, reply);
    if (status != FLY_BRIDGE_OK || reply->len) return status;
    if (b->snapshot.len) {
        *reply = b->snapshot;
        b->snapshot.len = 0;
    } else if (b->confirmed) {
        bridge_record(reply, b->version, FLY_BRIDGE_FINAL, b->epoch,
            b->local_final.tick, b->local_final.body, sizeof b->local_final.body);
    }
    return FLY_BRIDGE_OK;
}

static enum fly_bridge_status bridge_match_snapshot(struct fly_game_bridge *b,
    const struct bridge_request *req)
{
    if (bridge_role(b) != HOST_ROLE || !req->len || req->len > BRIDGE_SNAPSHOT_MAX ||
        !b->have_input || req->tick > b->input_tick)
        return FLY_BRIDGE_INVALID;
    return bridge_send(b, req->kind, req->tick, req->body.buffer + FLY_BRIDGE_HEADER,
                       req->len) == GAMELINK_OK ? FLY_BRIDGE_OK : FLY_BRIDGE_FULL;
}

static enum fly_bridge_status bridge_match_command(struct fly_game_bridge *b,
    struct bridge_request *req, struct fly_bridge_record *reply)
{
    if (req->version != b->version) return FLY_BRIDGE_VERSION_REFUSED;
    if (req->kind == FLY_BRIDGE_JOIN) return bridge_join_match(b, req, reply);
    if (req->kind == FLY_BRIDGE_STATUS) return bridge_match_poll(b, req, reply);
    if (b->ended) return b->ended;
    if (!b->joined) return FLY_BRIDGE_DISCONNECTED;
    if (req->epoch != b->epoch) return FLY_BRIDGE_WRONG_EPOCH;
    switch (req->kind) {
    case FLY_BRIDGE_INPUT: return bridge_match_input(b, req);
    case FLY_BRIDGE_FINAL: return bridge_match_final(b, req);
    case FLY_BRIDGE_LEAVE:
        if (req->len || req->tick) return FLY_BRIDGE_INVALID;
        return bridge_abort(b, FLY_BRIDGE_LEFT);
    case FLY_BRIDGE_SNAPSHOT: return bridge_match_snapshot(b, req);
    default: return FLY_BRIDGE_INVALID;
    }
}

void fly_game_bridge_exchange(struct fly_game_bridge *b,
    const uint8_t *request, size_t len, struct fly_bridge_record *reply)
{
    struct bridge_request req = {0};
    enum fly_bridge_status status = bridge_parse(request, len, &req);
    reply->len = 0;
    uint8_t version = b->negotiated ? b->version : 0;
    if (status == FLY_BRIDGE_OK) {
        if (req.version == 0 && req.kind == FLY_BRIDGE_HELLO) {
            version = 0;
            status = bridge_hello(b, &req);
        } else if (version == FLY_BRIDGE_MATCH_VERSION) {
            status = bridge_match_command(b, &req, reply);
        } else {
            status = bridge_command(b, &req, reply);
        }
    }
    const uint8_t code = (uint8_t)status;
    if (!reply->len)
        bridge_record(reply, version, FLY_BRIDGE_STATUS, 0, 0, &code, 1);
}

bool fly_game_bridge_serve(struct fly_game_bridge *b, const struct fly_bridge_ipc *ipc)
{
    uint8_t bytes[FLY_BRIDGE_RECORD + 1];
    int len = ipc->read(ipc->ctx, bytes, sizeof bytes);
    if (len > 0) {
        struct fly_bridge_record reply;
        fly_game_bridge_exchange(b, bytes, (size_t)len, &reply);
        if (ipc->write(ipc->ctx, reply.bytes, reply.len)) return true;
    }
    fly_game_bridge_disconnect(b);
    return false;
}
