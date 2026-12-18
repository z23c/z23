/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Node-side game match and local application bridge integration. */
#ifndef ZCL_BOOT_MESH_GAME_LOCAL_H
#define ZCL_BOOT_MESH_GAME_LOCAL_H

#include "config/boot_mesh_game.h"
#include "config/boot_mesh_game_bridge.h"
#include "gamelink/gamelink.h"

#include <stdatomic.h>

struct node_db;
struct mesh_stream;
struct game_link_wire;

#define GAME_HELLO_BYTES 65u
#define GAME_SETTINGS_BYTES 12u
#define GAME_APP_PAYLOAD_MAX 1180u
#define GAME_CLOSE_BYTES 41u

struct mesh_game_local {
    struct boot_svc_ctx *svc;
    struct node_db *ndb;
    struct mesh_game_bridge *bridge;
    uint8_t zid[32];
    _Atomic bool ready;
    _Atomic bool hosting;
    _Atomic bool busy;
    uint8_t pending_invite[32 + GAME_SETTINGS_BYTES];
    int64_t retry_at_ms;
    int64_t invite_deadline_ms;
};

enum game_phase {
    GAME_AWAIT_ROSTER,
    GAME_AWAIT_MATCH,
    GAME_AWAIT_RESPONSE,
    GAME_IN_MATCH,
    GAME_ENDED,
};

struct mesh_game_session {
    enum game_phase phase;
    struct mesh_game_local *local;
    uint8_t peer_zid[32];
    uint8_t declared_airships;
    uint8_t settings[GAME_SETTINGS_BYTES];
    uint8_t host_secret[32];
    uint64_t match_id;
    uint32_t ungranted;
    int64_t ping_at;
    struct gamelink link;
    struct mesh_stream *stream;
    struct game_link_wire *outgoing;
    const uint8_t *incoming;
    size_t incoming_len;
};

struct mesh_game_local *mesh_game_local_open(struct boot_svc_ctx *svc,
    struct node_db *ndb, const uint8_t zid[32], const char *path);
void mesh_game_local_poll(struct mesh_game_local *local);
void mesh_game_local_close(struct mesh_game_local *local);
struct mesh_game_local *mesh_game_local_current(void);
void mesh_game_local_wire(struct boot_svc_ctx *svc);
void mesh_game_local_shutdown(void);
void mesh_game_local_alias(struct mesh_game_local *local, const uint8_t zid[32],
                           uint8_t out[32]);
enum mesh_game_refusal boot_mesh_game_dial(struct mesh_game_local *local,
    const uint8_t peer_zid[32], const uint8_t settings[GAME_SETTINGS_BYTES]);

bool mesh_game_local_control(struct mesh_game_local *local, uint8_t kind,
                             const uint8_t *body, size_t len);
bool mesh_game_pairing_current(const struct mesh_game_session *s);
bool mesh_game_active_send_open(struct mesh_stream *st);
enum mesh_game_refusal mesh_game_active_data(struct mesh_stream *st,
    const uint8_t *payload, size_t len);
void mesh_game_active_finish(struct mesh_stream *st, const uint8_t *payload, size_t len,
                             const char *fallback);
void mesh_game_active_tick(struct mesh_stream *st, int64_t now);
bool mesh_game_link_open(struct mesh_game_session *s, const uint8_t guest_secret[32]);
bool mesh_game_link_send(struct mesh_game_session *s, const uint8_t *body, size_t len);
void mesh_game_link_receive(struct mesh_game_session *s, const uint8_t *wire, size_t len);
void mesh_game_link_stats(struct mesh_game_session *s);
void mesh_game_link_close(struct mesh_game_session *s);

#if defined(ZCL_TESTING)
void mesh_game_local_test_select(struct mesh_game_local *local);
#endif

#endif
