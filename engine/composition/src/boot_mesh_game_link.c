/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Bind gamelink keys and AEAD datagrams to one paired mesh match. */
#include "config/boot_mesh_game_local.h"
#include "config/mesh_stream.h"
#include "base/cleanse.h"
#include "base/serialize_le.h"
#include "crypto/hkdf_sha3.h"

#include <string.h>

struct game_link_wire {
    size_t len;
    uint8_t bytes[1 + GAMELINK_MAX_DATAGRAM];
};

/* The mesh carrier authenticates the sender and has no alternate address.
 * Gamelink's endpoint tuple is only an internal label for this ops session. */
static const uint8_t mesh_endpoint[4] = {127, 0, 0, 1};

static int game_link_stage(void *ctx, const uint8_t addr[4], uint16_t port,
                           const void *data, size_t len)
{
    (void)addr;
    (void)port;
    struct mesh_game_session *s = ctx;
    struct game_link_wire *out = s->outgoing;
    if (!out || out->len || len > GAMELINK_MAX_DATAGRAM ||
        len + 1 > s->stream->send_credit)
        return -1;
    out->bytes[0] = MESH_GAME_KIND_MATCH_STATE;
    memcpy(out->bytes + 1, data, len);
    out->len = len + 1;
    return (int)len;
}

static int game_link_take(void *ctx, void *data, size_t cap, uint8_t addr[4],
                          uint16_t *port)
{
    struct mesh_game_session *s = ctx;
    size_t len = s->incoming_len;
    if (!len || len > cap)
        return 0;
    memcpy(data, s->incoming, len);
    memcpy(addr, mesh_endpoint, sizeof(mesh_endpoint));
    *port = 1;
    s->incoming = NULL;
    s->incoming_len = 0;
    return (int)len;
}

bool mesh_game_link_open(struct mesh_game_session *s, const uint8_t guest_secret[32])
{
    static const uint8_t domain[] = "Z23/paired-game-link/v1";
    struct mesh_stream *st = s->stream;
    bool host = st->local_initiator;
    uint8_t secret[64], material[32];
    uint8_t context[32 + 32 + 32 + 8 + GAME_SETTINGS_BYTES];

    /* MATCH_OPEN and ACCEPT exchange independent secrets inside the
     * exact Noise session authorized by the pairing rows. The Noise
     * transcript, ordered ZIDs, match ID and rules bind that material
     * to this match without borrowing the record layer's rotating keys. */
    memcpy(secret, s->host_secret, 32);
    memcpy(secret + 32, guest_secret, 32);
    memcpy(context, st->transcript_hash, 32);
    memcpy(context + 32, host ? s->local->zid : s->peer_zid, 32);
    memcpy(context + 64, host ? s->peer_zid : s->local->zid, 32);
    zcl_write_u64_le(context + 96, s->match_id);
    memcpy(context + 104, s->settings, GAME_SETTINGS_BYTES);
    const struct gamelink_ops ops = {
        .ctx = s, .send = game_link_stage, .recv = game_link_take,
    };
    bool ok = hkdf_sha3_256(domain, sizeof(domain) - 1, secret, sizeof(secret),
                            context, sizeof(context), material, sizeof(material)) &&
              gamelink_open_ops(&s->link, material, sizeof(material), host,
                                 mesh_endpoint, 1, &ops, NULL) == GAMELINK_OK;
    memory_cleanse(secret, sizeof(secret));
    memory_cleanse(material, sizeof(material));
    memory_cleanse(s->host_secret, sizeof(s->host_secret));
    return ok;
}

static bool game_link_flush(struct mesh_game_session *s, struct game_link_wire *out)
{
    /* A mesh send can close the stream on revoked authority. Keep the
     * gamelink call and its callbacks off that teardown stack. */
    s->outgoing = NULL;
    return !out->len || mesh_stream_send(s->stream, out->bytes, out->len);
}

bool mesh_game_link_send(struct mesh_game_session *s, const uint8_t *body, size_t len)
{
    uint8_t payload[5 + GAME_APP_PAYLOAD_MAX];
    payload[0] = body[12];
    memcpy(payload + 1, body + 8, 4);
    memcpy(payload + 5, body + 16, len - 16);
    struct game_link_wire out = {0};
    s->outgoing = &out;
    enum gamelink_status status = gamelink_send(&s->link, payload, len - 11, NULL);
    bool sent = game_link_flush(s, &out);
    if (status == GAMELINK_OK && sent)
        return true;
    return body[12] == 0 && s->link.open &&
        (status == GAMELINK_RATE || status == GAMELINK_SEND_FAILED || !sent);
}

static void game_link_deliver(void *ctx, uint64_t seq, const uint8_t *payload,
                              size_t len)
{
    (void)seq;
    struct mesh_game_session *s = ctx;
    if (len < 5 || len > 5 + GAME_APP_PAYLOAD_MAX || payload[0] > 1)
        return;
    uint8_t body[16 + GAME_APP_PAYLOAD_MAX] = {0};
    zcl_write_u64_le(body, s->match_id);
    memcpy(body + 8, payload + 1, 4);
    body[12] = payload[0];
    uint64_t rtt_ms = s->link.rtt_us / 1000;
    zcl_write_u16_le(body + 14, rtt_ms > UINT16_MAX ? UINT16_MAX : (uint16_t)rtt_ms);
    memcpy(body + 16, payload + 5, len - 5);
    (void)mesh_game_bridge_send(s->local->bridge, MESH_GAME_BRIDGE_RX, body,
                                len + 11, payload[0] == 0);
}

void mesh_game_link_receive(struct mesh_game_session *s, const uint8_t *wire, size_t len)
{
    struct game_link_wire out = {0};
    s->outgoing = &out;
    s->incoming = wire;
    s->incoming_len = len;
    (void)gamelink_poll(&s->link, game_link_deliver, s);
    s->incoming = NULL;
    s->incoming_len = 0;
    (void)game_link_flush(s, &out);
    if (!s->link.open)
        mesh_stream_close(s->stream, MESH_STREAM_CLOSED_BY_SERVICE, NULL, 0);
}

static uint32_t game_saturate_u32(uint64_t n)
{
    return n > UINT32_MAX ? UINT32_MAX : (uint32_t)n;
}

void mesh_game_link_stats(struct mesh_game_session *s)
{
    struct game_link_wire out = {0};
    s->outgoing = &out;
    enum gamelink_status status = gamelink_ping(&s->link);
    (void)game_link_flush(s, &out);
    if (!s->link.open || status == GAMELINK_POLICY_REFUSED) {
        mesh_stream_close(s->stream, MESH_STREAM_CLOSED_BY_SERVICE, NULL, 0);
        return;
    }
    struct gamelink_stats stats;
    gamelink_stats(&s->link, &stats);
    uint8_t body[37] = {0};
    zcl_write_u64_le(body, s->match_id);
    zcl_write_u32_le(body + 8, game_saturate_u32(stats.rtt_us));
    zcl_write_u32_le(body + 12, game_saturate_u32(stats.jitter_us));
    zcl_write_u32_le(body + 16, game_saturate_u32(stats.loss_ppm));
    zcl_write_u64_le(body + 20, stats.sent_bytes);
    zcl_write_u64_le(body + 28, stats.recv_bytes);
    (void)mesh_game_bridge_send(s->local->bridge, MESH_GAME_BRIDGE_STATS,
                                body, sizeof(body), false);
}

void mesh_game_link_close(struct mesh_game_session *s)
{
    if (s->link.open)
        gamelink_close(&s->link);
    memory_cleanse(&s->link, sizeof(s->link));
    memory_cleanse(s->host_secret, sizeof(s->host_secret));
}
