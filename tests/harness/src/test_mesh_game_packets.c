/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Verify the encrypted datagram boundary in the game bridge fixture. */
#include "config/boot_mesh_game_local.h"
#include "config/mesh_stream.h"
#include "test/mesh_stream_fixture.h"
#include "test/mesh_stream_loopback.h"

#include <string.h>

void test_mesh_game_pump_packets(struct p2p_node *from, struct send_segment *queue,
    struct p2p_node *to, struct msg_processor *mp, struct mesh_game_local *local,
    int *verified);

struct game_packet_probe {
    struct mesh_game_local *local;
    uint64_t id;
    const uint8_t *packet;
    size_t len;
    bool replay;
    bool refused;
};

static bool game_check_bad_packet(struct mesh_stream *st, void *arg)
{
    struct game_packet_probe *probe = arg;
    struct mesh_game_session *s = st->service_state;
    if (st->ended || st->id != probe->id || !s || s->local != probe->local)
        return true;
    struct gamelink_stats before, after;
    gamelink_stats(&s->link, &before);
    mesh_game_link_receive(s, probe->packet, probe->len);
    gamelink_stats(&s->link, &after);
    probe->refused = before.recv == after.recv && (probe->replay
        ? after.dropped_old == before.dropped_old + 1
        : after.dropped_auth == before.dropped_auth + 1);
    return false;
}

static bool game_probe_packet(struct p2p_node *to, struct msg_processor *mp,
    struct game_packet_probe *probe, uint8_t *frame, size_t len)
{
    /* The mutation and replay enter at the match's datagram boundary. Only
     * the original record spends peer stream credit. */
    frame[len - 1] ^= 1;
    mesh_stream_visit(MESH_GAME_SERVICE_NAME, game_check_bad_packet, probe);
    frame[len - 1] ^= 1;
    if (!probe->refused || !mesh_stream_frame(mp, to, frame, len, NULL))
        return false;
    probe->replay = true;
    probe->refused = false;
    mesh_stream_visit(MESH_GAME_SERVICE_NAME, game_check_bad_packet, probe);
    return probe->refused;
}

void test_mesh_game_pump_packets(struct p2p_node *from, struct send_segment *queue,
    struct p2p_node *to, struct msg_processor *mp, struct mesh_game_local *local,
    int *verified)
{
    const size_t data = MESH_STREAM_FRAME_PREFIX_LEN + 1u + 8u + 2u;
    bool more;
    do {
        uint8_t wire[MESH_LOOP_WIRE_MAX];
        size_t len = mesh_loop_take(from, queue, to->transport, wire, sizeof(wire), &more);
        if (!more)
            break;
        uint8_t kind;
        uint64_t id;
        bool datagram = mesh_stream_test_read_header(wire, len, &kind, &id) &&
                        kind == MESH_STREAM_KIND_DATA && len > data &&
                        wire[data] == MESH_GAME_KIND_MATCH_STATE;
        if (!datagram) {
            if (!len || !mesh_stream_frame(mp, to, wire, len, NULL))
                *verified = -1;
            continue;
        }
        const size_t start = data + 1;
        if (len < start + GAMELINK_HEADER_BYTES + GAMELINK_TAG_BYTES ||
            memcmp(wire + start, "ZGL", 3) || *verified < 0) {
            *verified = -1;
            continue;
        }
        struct game_packet_probe probe = { .local = local, .id = id,
            .packet = wire + start, .len = len - start };
        bool admitted = *verified == 0 ? game_probe_packet(to, mp, &probe, wire, len)
                                       : mesh_stream_frame(mp, to, wire, len, NULL);
        *verified = admitted ? *verified + 1 : -1;
    } while (more);
}
