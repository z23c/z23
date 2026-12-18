/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Match invitation, consent, delivery, and teardown on game streams. */
#include "config/boot_mesh_game_local.h"
#include "config/mesh_stream.h"
#include "base/cleanse.h"
#include "base/serialize_le.h"
#include "platform/rng.h"

#include <string.h>

enum {
    GAME_ACCEPT = 6,
    GAME_OPEN_BYTES = 1 + 8 + GAME_SETTINGS_BYTES + 32,
    GAME_ACCEPT_BYTES = 1 + 8 + 32,
    GAME_WIRE_CLOSE_BYTES = 1 + GAME_CLOSE_BYTES - 8,
    GAME_INVITE_TIMEOUT = 30,
};

static void game_match_ready(struct mesh_game_session *s)
{
    uint8_t ready[54] = {0};
    zcl_write_u64_le(ready, s->match_id);
    memcpy(ready + 8, s->settings, 8);
    ready[16] = s->stream->local_initiator ? 0 : 1;
    ready[17] = 2;
    memcpy(ready + 18, s->settings + 9, 3);
    memcpy(ready + 21, s->peer_zid, 32);
    s->phase = GAME_IN_MATCH;
    if (!mesh_game_bridge_send(s->local->bridge, MESH_GAME_BRIDGE_READY,
                               ready, sizeof(ready), false))
        mesh_stream_close(s->stream, MESH_STREAM_CLOSED_BY_SERVICE, NULL, 0);
}

bool mesh_game_active_send_open(struct mesh_stream *st)
{
    struct mesh_game_session *s = st->service_state;
    s->stream = st;
    if (!mesh_game_pairing_current(s) || !rng_host_fill(s->host_secret, sizeof(s->host_secret)))
        return false;
    struct mesh_game_frame roster = { .kind = MESH_GAME_KIND_ROSTER };
#define AIRSHIP_ASSET(name_) +1
    roster.body.roster.asset_count = 0
#include "../fleet_airship_rules.def"
        ;
#undef AIRSHIP_ASSET
    memcpy(roster.body.roster.zid, s->local->zid, 32);
    uint8_t roster_wire[35];
    size_t len = mesh_game_compose(&roster, roster_wire, sizeof(roster_wire));
    if (!len || !mesh_stream_send(st, roster_wire, len))
        return false;

    uint8_t offer[GAME_OPEN_BYTES] = { MESH_GAME_KIND_MATCH_OPEN };
    zcl_write_u64_le(offer + 1, s->match_id);
    memcpy(offer + 9, s->settings, GAME_SETTINGS_BYTES);
    memcpy(offer + 9 + GAME_SETTINGS_BYTES, s->host_secret, 32);
    s->phase = GAME_AWAIT_RESPONSE;
    bool sent = mesh_stream_send(st, offer, sizeof(offer));
    memory_cleanse(offer, sizeof(offer));
    return sent;
}

static enum mesh_game_refusal game_incoming_roster(
    struct mesh_game_session *s, const uint8_t *wire, size_t len)
{
    struct mesh_game_frame roster;
    if (s->phase != GAME_AWAIT_ROSTER)
        return MESH_GAME_SEQUENCE;
    enum mesh_game_refusal result = mesh_game_parse(wire, len, &roster);
    if (result != MESH_GAME_OK)
        return result;
    if (memcmp(roster.body.roster.zid, s->peer_zid, 32))
        return MESH_GAME_ROSTER_IDENTITY_MISMATCH;
    s->phase = GAME_AWAIT_MATCH;
    return MESH_GAME_OK;
}

static enum mesh_game_refusal game_incoming_offer(
    struct mesh_game_session *s, const uint8_t *wire, size_t len)
{
    if (s->phase != GAME_AWAIT_MATCH)
        return MESH_GAME_SEQUENCE;
    if (len != GAME_OPEN_BYTES || !zcl_read_u64_le(wire + 1) ||
        wire[17] > MESH_GAME_AIRSHIPS_MAX)
        return MESH_GAME_MALFORMED;
    s->match_id = zcl_read_u64_le(wire + 1);
    memcpy(s->settings, wire + 9, GAME_SETTINGS_BYTES);
    memcpy(s->host_secret, wire + 9 + GAME_SETTINGS_BYTES, 32);
    s->phase = GAME_AWAIT_RESPONSE;
    uint8_t incoming[84];
    memcpy(incoming, s->peer_zid, 32);
    mesh_game_local_alias(s->local, s->peer_zid, incoming + 32);
    memcpy(incoming + 64, wire + 1, 8 + GAME_SETTINGS_BYTES);
    return mesh_game_bridge_send(s->local->bridge, MESH_GAME_BRIDGE_INCOMING,
                                 incoming, sizeof(incoming), false)
        ? MESH_GAME_OK : MESH_GAME_UNAVAILABLE;
}

static enum mesh_game_refusal game_incoming_accept(
    struct mesh_game_session *s, const uint8_t *wire, size_t len)
{
    if (!s->stream->local_initiator || s->phase != GAME_AWAIT_RESPONSE)
        return MESH_GAME_SEQUENCE;
    if (len != GAME_ACCEPT_BYTES || zcl_read_u64_le(wire + 1) != s->match_id)
        return MESH_GAME_MALFORMED;
    if (!mesh_game_link_open(s, wire + 9))
        return MESH_GAME_UNAVAILABLE;
    game_match_ready(s);
    return MESH_GAME_OK;
}

enum mesh_game_refusal mesh_game_active_data(struct mesh_stream *st,
    const uint8_t *wire, size_t len)
{
    struct mesh_game_session *s = st->service_state;
    if (!len)
        return MESH_GAME_MALFORMED;
    switch (wire[0]) {
    case MESH_GAME_KIND_ROSTER:
        return game_incoming_roster(s, wire, len);
    case MESH_GAME_KIND_MATCH_OPEN:
        return game_incoming_offer(s, wire, len);
    case GAME_ACCEPT:
        return game_incoming_accept(s, wire, len);
    case MESH_GAME_KIND_MATCH_STATE:
        if (s->phase != GAME_IN_MATCH)
            return MESH_GAME_SEQUENCE;
        if (len <= 1 || len > 1 + GAMELINK_MAX_DATAGRAM)
            return MESH_GAME_MALFORMED;
        mesh_game_link_receive(s, wire + 1, len - 1);
        return MESH_GAME_OK;
    case MESH_GAME_KIND_MATCH_CLOSE:
        if (!s->match_id || len != GAME_WIRE_CLOSE_BYTES)
            return MESH_GAME_SEQUENCE;
        st->remote_closed = true;
        mesh_stream_close(st, MESH_STREAM_CLOSED_BY_SERVICE, wire, len);
        return MESH_GAME_OK;
    default:
        return MESH_GAME_UNKNOWN_KIND;
    }
}

static void game_match_close(struct mesh_stream *st, uint8_t code, const char *reason)
{
    uint8_t wire[GAME_WIRE_CLOSE_BYTES] = { MESH_GAME_KIND_MATCH_CLOSE, code };
    size_t len = strlen(reason);
    memcpy(wire + 2, reason, len < 32 ? len : 32);
    mesh_stream_close(st, MESH_STREAM_CLOSED_BY_SERVICE, wire, sizeof(wire));
}

static void game_local_respond(struct mesh_game_session *s, bool accept)
{
    struct mesh_stream *st = s->stream;
    if (st->local_initiator || s->phase != GAME_AWAIT_RESPONSE)
        return;
    if (!accept) {
        game_match_close(st, 1, "declined");
        return;
    }
    uint8_t wire[GAME_ACCEPT_BYTES] = { GAME_ACCEPT };
    zcl_write_u64_le(wire + 1, s->match_id);
    bool ready = rng_host_fill(wire + 9, 32) &&
                 mesh_game_link_open(s, wire + 9) &&
                 mesh_stream_send(st, wire, sizeof(wire));
    memory_cleanse(wire, sizeof(wire));
    if (ready)
        game_match_ready(s);
    else
        game_match_close(st, 2, "match setup failed");
}

struct game_local_action {
    struct mesh_game_local *local;
    uint8_t kind;
    const uint8_t *body;
    size_t len;
};

static bool game_local_visit(struct mesh_stream *st, void *ctx)
{
    struct game_local_action *action = ctx;
    struct mesh_game_session *s = st->service_state;
    if (st->ended || !s || s->local != action->local)
        return true;
    if (!action->body) {
        game_match_close(st, 2, "local client disconnected");
        return false;
    }
    if (!s->match_id || zcl_read_u64_le(action->body) != s->match_id)
        return true;

    if (!mesh_game_pairing_current(s)) {
        game_match_close(st, 2, "game_peer_unpaired");
        return false;
    }

    switch (action->kind) {
    case MESH_GAME_BRIDGE_RESPOND:
        game_local_respond(s, action->body[8] == 1);
        break;
    case MESH_GAME_BRIDGE_TX:
        if (s->phase == GAME_IN_MATCH && !mesh_game_link_send(s, action->body, action->len))
            game_match_close(st, 2, "game transport failed");
        break;
    case MESH_GAME_BRIDGE_CLOSE: {
        uint8_t wire[GAME_WIRE_CLOSE_BYTES] = { MESH_GAME_KIND_MATCH_CLOSE };
        memcpy(wire + 1, action->body + 8, sizeof(wire) - 1);
        mesh_stream_close(st, MESH_STREAM_CLOSED_BY_SERVICE, wire, sizeof(wire));
        break;
    }
    }
    return false;
}

bool mesh_game_local_control(struct mesh_game_local *local, uint8_t kind,
                             const uint8_t *body, size_t len)
{
    struct game_local_action action = { local, kind, body, len };
    mesh_stream_visit(MESH_GAME_SERVICE_NAME, game_local_visit, &action);
    return true;
}

void mesh_game_active_finish(struct mesh_stream *st, const uint8_t *payload, size_t len,
                             const char *fallback)
{
    struct mesh_game_session *s = st->service_state;
    struct mesh_game_local *local = s->local;
    mesh_game_link_close(s);
    s->local = NULL;

    if (s->match_id && atomic_load(&local->ready)) {
        uint8_t body[GAME_CLOSE_BYTES] = {0};
        zcl_write_u64_le(body, s->match_id);
        if (len == GAME_WIRE_CLOSE_BYTES && payload[0] == MESH_GAME_KIND_MATCH_CLOSE) {
            memcpy(body + 8, payload + 1, sizeof(body) - 8);
        } else {
            body[8] = 2;
            if (!len) {
                payload = (const uint8_t *)fallback;
                len = strlen(fallback);
            }
            memcpy(body + 9, payload, len < 32 ? len : 32);
        }
        (void)mesh_game_bridge_send(local->bridge, MESH_GAME_BRIDGE_CLOSE,
                                    body, sizeof(body), false);
    }
    atomic_store(&local->busy, false);
}

void mesh_game_active_tick(struct mesh_stream *st, int64_t now)
{
    struct mesh_game_session *s = st->service_state;
    if (s->phase != GAME_IN_MATCH) {
        if (now - st->opened_unix >= GAME_INVITE_TIMEOUT)
            game_match_close(st, 2, "invite timed out");
        return;
    }
    if (now >= s->ping_at) {
        s->ping_at = now + 2;
        mesh_game_link_stats(s);
    }
}
