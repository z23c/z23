/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Two local clients drive production game frames through a paired Noise link.
 */
#include "test/test_core.h"
#if defined(__unix__) || defined(__APPLE__)
#include "base/serialize_le.h"
#include "chain/chainparams.h"
#include "config/boot_internal.h"
#include "config/boot_mesh_game_bridge.h"
#include "config/boot_mesh_game_local.h"
#include "config/mesh_stream.h"
#include "config/runtime.h"
#include "test/mesh_stream_loopback.h"
#include "test/mesh_term_fixture.h"
#include <poll.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
void test_mesh_game_pump_packets(struct p2p_node *from, struct send_segment *queue,
    struct p2p_node *to, struct msg_processor *mp, struct mesh_game_local *local,
    int *verified);
struct bridge_side {
    struct net_manager net;
    struct msg_processor mp;
    struct boot_svc_ctx svc;
    struct db_service db;
    struct app_runtime_context runtime;
    struct p2p_node *peer;
    struct send_segment *queue;
    struct mesh_game_local *local;
    const uint8_t *zid;
    int fd;
    int encrypted;
    bool mutexes;
};
static int bridge_connect(const char *path)
{
    struct sockaddr_un address = { .sun_family = AF_UNIX };
    if (strlen(path) >= sizeof(address.sun_path))
        return -1;
    memcpy(address.sun_path, path, strlen(path) + 1);
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0)
        return -1;
    if (connect(fd, (struct sockaddr *)&address, sizeof(address)) == 0)
        return fd;
    close(fd);
    return -1;
}
static void bridge_bind_side(struct bridge_side *side)
{
    app_runtime_set_current(&side->runtime);
    mesh_stream_test_bind(&side->svc);
    mesh_game_local_test_select(side->local);
}
static bool bridge_side_open(struct bridge_side *side, struct node_db *ndb,
                             struct noise_transport *transport, bool inbound,
                             const uint8_t zid[32], const char *path)
{
    zcl_mutex_init(&side->net.cs_nodes);
    zcl_mutex_init(&side->net.cs_last_node_id);
    side->mutexes = true;
    struct net_address address = {0};
    side->peer = p2p_node_create(&side->net, ZCL_INVALID_SOCKET, &address,
                                 "game-bridge", inbound);
    if (!side->peer)
        return false;
    side->queue = mesh_loop_sentinel(side->peer);
    if (!side->queue)
        return false;
    side->peer->transport = transport;
    atomic_store(&side->peer->state, PEER_HANDSHAKE_COMPLETE);
    side->net.nodes = &side->peer;
    side->net.num_nodes = 1;
    side->net.noise_enabled = true;
    side->mp.params = chain_params_get();
    side->mp.net_mgr = &side->net;
    side->svc.msg_processor = &side->mp;
    side->db.node_db = ndb;
    side->db.started = true;
    side->runtime.db_service = &side->db;
    side->zid = zid;
    bridge_bind_side(side);
    side->local = mesh_game_local_open(&side->svc, ndb, zid, path);
    if (!side->local)
        return false;
    side->fd = bridge_connect(path);
    return side->fd >= 0;
}
static void bridge_side_close(struct bridge_side *side)
{
    if (side->local) {
        bridge_bind_side(side);
        mesh_game_local_close(side->local);
    }
    if (side->fd >= 0)
        close(side->fd);
    if (side->peer) {
        mesh_loop_free_queue(side->peer, side->queue);
        p2p_node_free(side->peer);
    }
    free(side->queue);
    if (side->mutexes) {
        zcl_mutex_destroy(&side->net.cs_last_node_id);
        zcl_mutex_destroy(&side->net.cs_nodes);
    }
}
static bool bridge_pair_side(struct node_db *ndb, const uint8_t genesis[32],
                             const uint8_t peer_zid[32],
                             const uint8_t peer_noise[32])
{
    struct db_mesh_pairing row = {
        .capability_mask = MESH_PAIRING_CAP_STATUS_READ,
        .delegation_sequence = 7,
        .paired_at = 1,
        .expires_at = INT64_C(4102444800),
    };
    memcpy(row.network_genesis, genesis, 32);
    memcpy(row.peer_master_pubkey, peer_zid, 32);
    memcpy(row.peer_noise_pubkey, peer_noise, 32);
    return mesh_pairing_id_derive(genesis, peer_zid, peer_noise, row.pairing_id) &&
           db_mesh_pairing_insert(ndb, &row);
}
static void bridge_step(struct bridge_side *from, struct bridge_side *to)
{
    bridge_bind_side(from);
    mesh_game_local_poll(from->local);
    bridge_bind_side(to);
    test_mesh_game_pump_packets(from->peer, from->queue, to->peer, &to->mp,
                                to->local, &from->encrypted);
}
static void bridge_drive(struct bridge_side sides[2])
{
    for (size_t i = 0; i < 3; ++i) {
        bridge_step(&sides[0], &sides[1]);
        bridge_step(&sides[1], &sides[0]);
    }
}
static bool bridge_write(int fd, uint8_t kind, const uint8_t *body, size_t len)
{
    uint8_t frame[8 + MESH_GAME_BRIDGE_BODY_MAX] = {0};
    if (len > MESH_GAME_BRIDGE_BODY_MAX)
        return false;
    zcl_write_u32_le(frame, (uint32_t)len);
    frame[4] = kind;
    memcpy(frame + 8, body, len);
    return write(fd, frame, 8 + len) == (ssize_t)(8 + len);
}
static bool bridge_read_exact(int fd, uint8_t *out, size_t len)
{
    while (len) {
        struct pollfd ready = { .fd = fd, .events = POLLIN };
        if (poll(&ready, 1, 0) != 1)
            return false;
        ssize_t n = read(fd, out, len);
        if (n <= 0)
            return false;
        out += n;
        len -= (size_t)n;
    }
    return true;
}

static bool bridge_expect(int fd, uint8_t kind, uint8_t *out, size_t len)
{
    uint8_t header[8];
    return bridge_read_exact(fd, header, sizeof(header)) &&
           zcl_read_u32_le(header) == len && header[4] == kind &&
           header[5] == 0 && zcl_read_u16_le(header + 6) == 0 &&
           bridge_read_exact(fd, out, len);
}

static bool bridge_hello(struct bridge_side sides[2], size_t at)
{
    uint8_t hello[36] = { 1, 0, 0, 0, 's', 'k', 'y', 'c', 'o', 'm', 'b', 'a', 't' };
    uint8_t reply[70];
    struct bridge_side *side = &sides[at];
    if (!bridge_write(side->fd, MESH_GAME_BRIDGE_HELLO, hello, sizeof(hello)))
        return false;
    bridge_drive(sides);
    return bridge_expect(side->fd, MESH_GAME_BRIDGE_HELLO, reply, sizeof(reply)) &&
           zcl_read_u32_le(reply) == 1 && memcmp(reply + 4, side->zid, 32) == 0 &&
           zcl_read_u16_le(reply + 68) == 1;
}

static const uint8_t game_settings[12] = { 0x49, 0x67, 0, 0, 0, 0, 0, 0,
                                          2, 0, 10, 0 };

static bool bridge_invite(struct bridge_side sides[2], uint64_t *match)
{
    uint8_t invite[44], incoming[84];
    memcpy(invite, sides[1].zid, 32);
    memcpy(invite + 32, game_settings, sizeof(game_settings));
    if (!bridge_write(sides[1].fd, MESH_GAME_BRIDGE_HOST, game_settings,
                      sizeof(game_settings)))
        return false;
    bridge_drive(sides);
    if (!bridge_write(sides[0].fd, MESH_GAME_BRIDGE_HOST, game_settings,
                      sizeof(game_settings)) ||
        !bridge_write(sides[0].fd, MESH_GAME_BRIDGE_INVITE, invite, sizeof(invite)))
        return false;
    bridge_drive(sides);
    if (!bridge_expect(sides[1].fd, MESH_GAME_BRIDGE_INCOMING, incoming,
                       sizeof(incoming)))
        return false;
    *match = zcl_read_u64_le(incoming + 64);
    return *match != 0 && memcmp(incoming, sides[0].zid, 32) == 0 &&
           memcmp(incoming + 72, game_settings, sizeof(game_settings)) == 0;
}

static bool bridge_respond(struct bridge_side sides[2], uint64_t match, bool accept)
{
    uint8_t respond[9];
    zcl_write_u64_le(respond, match);
    respond[8] = accept ? 1 : 0;
    if (!bridge_write(sides[1].fd, MESH_GAME_BRIDGE_RESPOND, respond,
                      sizeof(respond)))
        return false;
    bridge_drive(sides);
    return true;
}

static bool bridge_ready(const struct bridge_side sides[2], size_t at,
                         uint64_t match)
{
    uint8_t ready[54];
    if (!bridge_expect(sides[at].fd, MESH_GAME_BRIDGE_READY, ready, sizeof(ready)))
        return false;
    return zcl_read_u64_le(ready) == match && memcmp(ready + 8, game_settings, 8) == 0 &&
           ready[16] == at && ready[17] == 2 && ready[18] == game_settings[9] &&
           memcmp(ready + 19, game_settings + 10, 2) == 0 &&
           memcmp(ready + 21, sides[1 - at].zid, 32) == 0 && ready[53] == 0;
}

static bool bridge_close_notice(int fd, uint64_t match, uint8_t code)
{
    uint8_t body[41];
    return bridge_expect(fd, MESH_GAME_BRIDGE_CLOSE, body, sizeof(body)) &&
           zcl_read_u64_le(body) == match && body[8] == code;
}

static bool bridge_ticks(struct bridge_side sides[2], uint64_t match)
{
    for (uint32_t tick = 1; tick <= 120; ++tick) {
        for (size_t at = 0; at < 2; ++at) {
            uint8_t tx[20] = {0};
            zcl_write_u64_le(tx, match);
            zcl_write_u32_le(tx + 8, tick);
            tx[12] = (uint8_t)(tick % 2);
            zcl_write_u32_le(tx + 16, tick + 200u * (uint32_t)at);
            if (!bridge_write(sides[at].fd, MESH_GAME_BRIDGE_TX, tx, sizeof(tx)))
                return false;
            bridge_drive(sides);
            uint8_t rx[20];
            if (!bridge_expect(sides[1 - at].fd, MESH_GAME_BRIDGE_RX, rx, sizeof(rx)) ||
                memcmp(rx, tx, 13) != 0 || rx[13] != 0 ||
                memcmp(rx + 16, tx + 16, 4) != 0)
                return false;
        }
    }
    return true;
}

static bool bridge_close_match(struct bridge_side sides[2], uint64_t match)
{
    uint8_t body[41] = {0};
    zcl_write_u64_le(body, match);
    memcpy(body + 9, "finished", sizeof("finished"));
    if (!bridge_write(sides[0].fd, MESH_GAME_BRIDGE_CLOSE, body, sizeof(body)))
        return false;
    bridge_drive(sides);
    return bridge_close_notice(sides[1].fd, match, 0) &&
           bridge_close_notice(sides[0].fd, match, 0);
}

static bool bridge_bad_eof(struct bridge_side sides[2], bool oversized)
{
    uint8_t bad[] = { 0, 0, 0, 0, MESH_GAME_BRIDGE_HELLO, 1, 0, 0 };
    if (oversized) {
        zcl_write_u32_le(bad, MESH_GAME_BRIDGE_BODY_MAX + 1);
        bad[5] = 0;
    }
    int fd = sides[0].fd;
    if (write(fd, bad, sizeof(bad)) != (ssize_t)sizeof(bad))
        return false;
    bridge_drive(sides);
    struct pollfd ready = { .fd = fd, .events = POLLIN };
    uint8_t byte;
    return poll(&ready, 1, 0) == 1 && read(fd, &byte, 1) == 0;
}

int test_mesh_game_bridge(void);

int test_mesh_game_bridge(void)
{
    int failures = 0;
    struct mesh_term_fixture fixture = {0};
    struct node_db other_db = {0};
    struct bridge_side sides[2] = { { .fd = -1 }, { .fd = -1 } };
    char dir[256], path_a[280], path_b[280], db_path[280];
    test_make_tmpdir(dir, sizeof(dir), "mgb", "duel");
    snprintf(path_a, sizeof(path_a), "%s/a", dir);
    snprintf(path_b, sizeof(path_b), "%s/b", dir);
    snprintf(db_path, sizeof(db_path), "%s/other.db", dir);

    TEST("mesh game bridge: real local clients decline, play both ways, and rematch") {
        ASSERT(mesh_term_fixture_open(&fixture, dir));
        ASSERT(node_db_open(&other_db, db_path));
        struct mesh_term_peer *guest = &fixture.term_peer;
        const uint8_t *guest_zid = guest->delegation.doc.master_pubkey;
        ASSERT(mesh_term_pair_row(&fixture, guest, MESH_PAIRING_CAP_STATUS_READ,
                                  1, INT64_C(4102444800)));
        ASSERT(bridge_pair_side(&other_db, fixture.genesis, fixture.resp_master_pub,
                                fixture.resp_noise_pub));
        ASSERT(boot_mesh_game_register_service());
        ASSERT(bridge_side_open(&sides[0], &fixture.ndb, fixture.res_term, true,
                                fixture.resp_master_pub, path_a));
        ASSERT(bridge_side_open(&sides[1], &other_db, guest->ini, false,
                                guest_zid, path_b));
        ASSERT(bridge_hello(sides, 0));
        ASSERT(bridge_hello(sides, 1));
        uint8_t stranger[32];
        mesh_term_fill32(stranger, 0x77);
        bridge_bind_side(&sides[0]);
        ASSERT_EQ(boot_mesh_game_dial(sides[0].local, stranger, game_settings),
                  MESH_GAME_PEER_UNPAIRED);

        uint64_t declined, match, rematch;
        ASSERT(bridge_invite(sides, &declined));
        ASSERT(bridge_respond(sides, declined, false));
        ASSERT(bridge_close_notice(sides[0].fd, declined, 1));
        ASSERT(bridge_close_notice(sides[1].fd, declined, 1));

        ASSERT(bridge_invite(sides, &match));
        ASSERT(match != declined);
        ASSERT(bridge_respond(sides, match, true));
        ASSERT(bridge_ready(sides, 0, match));
        ASSERT(bridge_ready(sides, 1, match));
        ASSERT(bridge_ticks(sides, match));
        ASSERT(sides[0].encrypted == 120 && sides[1].encrypted == 120);
        ASSERT(bridge_close_match(sides, match));

        ASSERT(bridge_invite(sides, &rematch));
        ASSERT(rematch != match && rematch != declined);
        ASSERT(bridge_respond(sides, rematch, true));
        ASSERT(bridge_ready(sides, 0, rematch));
        ASSERT(bridge_ready(sides, 1, rematch));
        ASSERT(bridge_bad_eof(sides, true));
        ASSERT(bridge_close_notice(sides[1].fd, rematch, 2));
        close(sides[0].fd);
        sides[0].fd = bridge_connect(path_a);
        ASSERT(sides[0].fd >= 0 && bridge_hello(sides, 0));
        ASSERT(bridge_invite(sides, &rematch) && bridge_respond(sides, rematch, true));
        ASSERT(bridge_ready(sides, 0, rematch) && bridge_ready(sides, 1, rematch));
        ASSERT(bridge_close_match(sides, rematch));
        ASSERT(bridge_bad_eof(sides, false));
        PASS();
    }

_test_next:
    mesh_stream_test_reset();
    mesh_stream_service_unregister(MESH_GAME_SERVICE_NAME);
    bridge_side_close(&sides[0]);
    bridge_side_close(&sides[1]);
    mesh_game_local_test_select(NULL);
    mesh_stream_test_bind(NULL);
    app_runtime_set_current(NULL);
    if (other_db.open)
        node_db_close(&other_db);
    mesh_term_fixture_close(&fixture);
    test_rm_rf_recursive(dir);
    return failures;
}
#else
int test_mesh_game_bridge(void);
int test_mesh_game_bridge(void) { return 0; }
#endif
