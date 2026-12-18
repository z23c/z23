/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Serve the local Z23_GAME_BRIDGE_V1 lobby and match controls. */
#include "config/boot_mesh_game_local.h"
#include "config/boot_internal.h"
#include "boot_mesh_status_internal.h"
#include "boot_mesh_invite_private.h"
#include "mesh_stream_internal.h"
#include "base/cleanse.h"
#include "base/safe_alloc.h"
#include "base/serialize_le.h"
#include "models/mesh_pairing.h"
#include "models/zid_identity.h"
#include "net/msgprocessor.h"
#include "net/net.h"
#include "platform/time_compat.h"
#include "supervisors/domains.h"
#include "util/log_macros.h"
#include "util/supervisor.h"
#include "util/sync.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define GAME_PEER_ROW_BYTES 66u
#define GAME_PEERS_MAX ((MESH_GAME_BRIDGE_BODY_MAX - 2u) / GAME_PEER_ROW_BYTES)

static _Atomic(struct mesh_game_local *) g_game_local;
static struct liveness_contract g_game_contract;
static supervisor_child_id g_game_child = SUPERVISOR_INVALID_ID;
static zcl_once_t g_game_pump_once = ZCL_ONCE_INIT;
static zcl_mutex_t g_game_pump_lock;

static void game_init_pump_lock(void)
{
    zcl_mutex_init(&g_game_pump_lock);
}

struct mesh_game_local *mesh_game_local_current(void)
{
    return atomic_load(&g_game_local);
}

void mesh_game_local_alias(struct mesh_game_local *local, const uint8_t zid[32],
                           uint8_t out[32])
{
    struct zid_identity identity;
    memset(out, 0, 32);
    if (db_zid_identity_find(local->ndb, zid, &identity)) {
        size_t len = strlen(identity.name);
        memcpy(out, identity.name, len < 31 ? len : 31);
    }
}

static unsigned game_list_pairings(struct mesh_game_local *local,
                                   struct db_mesh_pairing rows[GAME_PEERS_MAX])
{
    int found = db_mesh_pairing_list_live_checked(local->ndb, rows, GAME_PEERS_MAX,
        MESH_PAIRING_CAP_STATUS_READ, (int64_t)platform_time_wall_time_t());
    return found > 0 ? (unsigned)found : 0;
}

static bool game_local_identity(struct mesh_game_local *local)
{
    if (memcmp(local->zid, (const uint8_t[32]){0}, 32))
        return true;
    uint8_t online_pub[32], online_secret[32], zid[32];
    bool ok = boot_mesh_local_identity(local->ndb, local->svc->datadir,
                                       zid, online_pub, online_secret);
    memory_cleanse(online_secret, sizeof(online_secret));
    if (ok)
        memcpy(local->zid, zid, 32);
    return ok;
}

static bool game_bridge_hello(struct mesh_game_local *local, const uint8_t *body,
                              size_t len)
{
    if (len != 36u || zcl_read_u32_le(body) != 1 || !body[4] ||
        atomic_load(&local->ready) || !game_local_identity(local))
        return false;
    struct db_mesh_pairing rows[GAME_PEERS_MAX];
    uint8_t hello[70] = {0};
    zcl_write_u32_le(hello, 1);
    memcpy(hello + 4, local->zid, 32);
    mesh_game_local_alias(local, local->zid, hello + 36);
    zcl_write_u16_le(hello + 68, (uint16_t)game_list_pairings(local, rows));
    if (!mesh_game_bridge_send(local->bridge, MESH_GAME_BRIDGE_HELLO,
                               hello, sizeof(hello), false))
        return false;
    atomic_store(&local->ready, true);
    return true;
}

static uint8_t game_peer_online(struct mesh_game_local *local, const uint8_t noise[32])
{
    struct net_manager *net = local->svc->msg_processor->net_mgr;
    struct noise_transport_snapshot snap;
    struct p2p_node *node = net ? boot_mesh_find_session_peer(net, noise, &snap) : NULL;
    if (!node)
        return 0;
    mesh_stream_drop_peer(net, node);
    return 1;
}

static bool game_bridge_peers(struct mesh_game_local *local)
{
    struct db_mesh_pairing rows[GAME_PEERS_MAX];
    uint8_t body[MESH_GAME_BRIDGE_BODY_MAX] = {0};
    unsigned count = game_list_pairings(local, rows);
    zcl_write_u16_le(body, (uint16_t)count);
    for (unsigned i = 0; i < count; i++) {
        uint8_t *row = body + 2u + GAME_PEER_ROW_BYTES * i;
        memcpy(row, rows[i].peer_master_pubkey, 32);
        mesh_game_local_alias(local, row, row + 32);
        row[64] = game_peer_online(local, rows[i].peer_noise_pubkey);
    }
    return mesh_game_bridge_send(local->bridge, MESH_GAME_BRIDGE_PEERS,
                                 body, 2u + GAME_PEER_ROW_BYTES * count, false);
}

static bool game_bridge_invite_result(struct mesh_game_local *local,
                                      enum mesh_game_refusal result)
{
    if (result == MESH_GAME_OK)
        return true;
    uint8_t close_body[GAME_CLOSE_BYTES] = {0};
    close_body[8] = 2;
    const char *reason = mesh_game_refusal_string(result);
    memcpy(close_body + 9, reason, strlen(reason));
    return mesh_game_bridge_send(local->bridge, MESH_GAME_BRIDGE_CLOSE,
                                 close_body, sizeof(close_body), false);
}

static bool game_bridge_invite(struct mesh_game_local *local, const uint8_t *body)
{
    if (local->invite_deadline_ms)
        return game_bridge_invite_result(local, MESH_GAME_UNAVAILABLE);
    enum mesh_game_refusal result = boot_mesh_game_dial(local, body, body + 32);
    if (result != MESH_GAME_ROUTE_PENDING)
        return game_bridge_invite_result(local, result);
    int64_t now = platform_time_monotonic_ms();
    if (now <= 0)
        return game_bridge_invite_result(local, MESH_GAME_UNAVAILABLE);
    memcpy(local->pending_invite, body, sizeof(local->pending_invite));
    local->invite_deadline_ms = now + 15000;
    local->retry_at_ms = now + 1000;
    boot_mesh_redial_wake();
    return true;
}

static void game_bridge_retry(struct mesh_game_local *local, int64_t now)
{
    if (!local->invite_deadline_ms || now < local->retry_at_ms)
        return;
    const uint8_t *body = local->pending_invite;
    enum mesh_game_refusal result = boot_mesh_game_dial(local, body, body + 32);
    if (result == MESH_GAME_ROUTE_PENDING && now < local->invite_deadline_ms) {
        local->retry_at_ms = now + 1000;
        return;
    }
    local->invite_deadline_ms = 0;
    (void)game_bridge_invite_result(local, result == MESH_GAME_ROUTE_PENDING
                                         ? MESH_GAME_PEER_OFFLINE : result);
}

static bool game_bridge_match(struct mesh_game_local *local, uint8_t kind,
                               const uint8_t *body, size_t len)
{
    switch (kind) {
    case MESH_GAME_BRIDGE_RESPOND:
        if (len != 9 || body[8] > 1)
            return false;
        break;
    case MESH_GAME_BRIDGE_CLOSE:
        if (len != GAME_CLOSE_BYTES)
            return false;
        if (!zcl_read_u64_le(body))
            local->invite_deadline_ms = 0;
        break;
    case MESH_GAME_BRIDGE_TX:
        if (len < 16 || len > 16 + GAME_APP_PAYLOAD_MAX ||
            body[12] > 1 || body[13] || body[14] || body[15])
            return false;
        break;
    default:
        return false;
    }
    return mesh_game_local_control(local, kind, body, len);
}

static bool game_bridge_receive(void *ctx, uint8_t kind, const uint8_t *body, size_t len)
{
    struct mesh_game_local *local = ctx;
    if (kind == MESH_GAME_BRIDGE_HELLO)
        return game_bridge_hello(local, body, len);
    if (!atomic_load(&local->ready))
        return false;
    switch (kind) {
    case MESH_GAME_BRIDGE_LIST:
        return len == 0 && game_bridge_peers(local);
    case MESH_GAME_BRIDGE_HOST:
        if (len != GAME_SETTINGS_BYTES || body[8] > MESH_GAME_AIRSHIPS_MAX)
            return false;
        atomic_store(&local->hosting, true);
        return true;
    case MESH_GAME_BRIDGE_INVITE:
        return len == 32 + GAME_SETTINGS_BYTES && body[40] <= MESH_GAME_AIRSHIPS_MAX &&
               game_bridge_invite(local, body);
    default:
        return game_bridge_match(local, kind, body, len);
    }
}

static void game_bridge_disconnect(void *ctx)
{
    struct mesh_game_local *local = ctx;
    atomic_store(&local->hosting, false);
    local->invite_deadline_ms = 0;
    atomic_store(&local->ready, false);
    (void)mesh_game_local_control(local, 0, NULL, 0);
}

struct mesh_game_local *mesh_game_local_open(struct boot_svc_ctx *svc,
    struct node_db *ndb, const uint8_t zid[32], const char *path)
{
    if (!svc || !svc->msg_processor || !ndb)
        return NULL;
    struct mesh_game_local *local = zcl_calloc(1, sizeof(*local), "mesh_game_local");
    if (!local)
        return NULL;
    local->svc = svc;
    local->ndb = ndb;
    if (zid)
        memcpy(local->zid, zid, 32);
    local->bridge = mesh_game_bridge_open(path, game_bridge_receive,
                                          game_bridge_disconnect, local);
    if (!local->bridge) {
        free(local);
        return NULL;
    }
    return local;
}

void mesh_game_local_poll(struct mesh_game_local *local)
{
    if (local) {
        mesh_game_bridge_poll(local->bridge);
        game_bridge_retry(local, platform_time_monotonic_ms());
    }
}

void mesh_game_local_close(struct mesh_game_local *local)
{
    if (local) {
        game_bridge_disconnect(local);
        mesh_game_bridge_close(local->bridge);
        free(local);
    }
}

static void game_pump_tick(struct liveness_contract *contract)
{
    (void)contract;
    zcl_mutex_lock(&g_game_pump_lock);
    mesh_game_local_poll(mesh_game_local_current());
    zcl_mutex_unlock(&g_game_pump_lock);
}

void mesh_game_local_wire(struct boot_svc_ctx *svc)
{
    if (!svc || !svc->datadir || !zcl_once_call(&g_game_pump_once, game_init_pump_lock))
        return;
    char path[108];
    int len = snprintf(path, sizeof(path), "%s/game-bridge.sock", svc->datadir);
    if (len < 0 || (size_t)len >= sizeof(path)) {
        LOG_ERROR("net.mesh_game", "datadir path is too long for the game bridge");
        return;
    }
    struct mesh_game_local *local = mesh_game_local_open(svc, boot_node_db(svc), NULL, path);
    if (!local)
        return;
    atomic_store(&g_game_local, local);
    liveness_contract_init(&g_game_contract, "net.mesh_game_bridge");
    g_game_contract.on_tick = game_pump_tick;
    g_game_contract.period_us = 20000;
    supervisor_domains_init();
    g_game_child = supervisor_register_in_domain(g_net_sup, &g_game_contract);
    if (g_game_child == SUPERVISOR_INVALID_ID) {
        mesh_game_local_shutdown();
        LOG_ERROR("net.mesh_game", "could not register game bridge supervisor");
        return;
    }
    supervisor_set_progress_exempt(g_game_child, "local game clients may be absent");
    supervisor_request_min_tick_ms(20);
}

void mesh_game_local_shutdown(void)
{
    if (!zcl_once_call(&g_game_pump_once, game_init_pump_lock))
        return;
    if (g_game_child != SUPERVISOR_INVALID_ID) {
        supervisor_unregister(g_game_child);
        g_game_child = SUPERVISOR_INVALID_ID;
    }
    zcl_mutex_lock(&g_game_pump_lock);
    mesh_game_local_close(atomic_exchange(&g_game_local, NULL));
    zcl_mutex_unlock(&g_game_pump_lock);
}

#if defined(ZCL_TESTING)
void mesh_game_local_test_select(struct mesh_game_local *local)
{
    atomic_store(&g_game_local, local);
}
#endif
