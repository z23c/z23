/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Exercise owner invite redemption across encrypted loopback TCP. */
#include "test/test_core.h"

#include "base/cleanse.h"
#include "config/boot_internal.h"
#include "../../../engine/composition/src/boot_mesh_invite_private.h"
#include "config/boot_mesh_status.h"
#include "json/json.h"
#include "models/mesh_pairing.h"
#include "models/zid_identity.h"
#include "net/noise_transport.h"
#include "net/v2_identity.h"
#include "platform/socket_compat.h"
#include "platform/time_compat.h"
#include "services/p2p_node_noise.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct invite_machine {
    struct node_db ndb;
    struct db_service db;
    struct connman conn;
    struct msg_processor mp;
    struct boot_svc_ctx svc;
    bool conn_open;
};

static bool machine_open(struct invite_machine *m, const char *name)
{
    char dir[256], error[160];
    test_make_tmpdir(dir, sizeof(dir), "mesh_invite_loopback", name);
    db_service_init(&m->db);
    struct node_signals signals = {0};
    const struct chain_params *params = chain_params_get();
    m->conn_open = connman_init(&m->conn, params, &signals);
    if (!m->conn_open || !node_db_open(&m->ndb, ":memory:") ||
        !db_service_attach(&m->db, &m->ndb) ||
        !db_service_start_test_worker(&m->db))
        return false;
    struct net_manager *nm = &m->conn.manager;
    if (!v2_identity_load_or_create(dir, nm->identity_priv, nm->identity_pub,
                                    error, sizeof(error)))
        return false;
    nm->noise_enabled = true;
    m->mp.params = params;
    m->mp.net_mgr = nm;
    m->svc.msg_processor = &m->mp;
    m->svc.connman = &m->conn;
    m->svc.runtime.db_service = &m->db;
    return true;
}

static void machine_close(struct invite_machine *m)
{
    db_service_stop(&m->db);
    if (m->ndb.open)
        node_db_close(&m->ndb);
    if (m->conn_open)
        connman_free(&m->conn);
}

static bool listen_loopback(zcl_socket_t *listener, char endpoint[64], uint16_t requested)
{
    *listener = platform_socket_open(AF_INET, SOCK_STREAM, 0, true, false);
    if (*listener == ZCL_INVALID_SOCKET)
        return false;
    struct sockaddr_storage addr;
    socklen_t size;
    char host[48];
    uint16_t port;
    if (platform_socket_set_reuse_address(*listener, true) != 0 ||
        !platform_socket_listen_address("127.0.0.1", requested, false, &addr, &size) ||
        platform_socket_bind(*listener, (const struct sockaddr *)&addr, size) != 0 ||
        platform_socket_listen(*listener, 4) != 0 ||
        !platform_socket_local_name(*listener, host, sizeof(host), &port))
        return false;
    snprintf(endpoint, 64, "%s:%u", host, (unsigned)port);
    return true;
}

static struct p2p_node *accept_machine(struct invite_machine *issuer,
                                      zcl_socket_t listener)
{
    if (platform_socket_wait_readable(listener, 10) != 1)
        return NULL;
    struct sockaddr_storage remote;
    size_t length = sizeof(remote);
    zcl_socket_t fd = platform_socket_accept(listener, (struct sockaddr *)&remote,
                                              &length);
    if (fd == ZCL_INVALID_SOCKET)
        return NULL;
    struct net_address addr = {0};
    struct net_manager *nm = &issuer->conn.manager;
    struct p2p_node *peer = p2p_node_create(nm, fd, &addr, "issuer-loopback", true);
    if (!peer) {
        close_socket(&fd);
        return NULL;
    }
    peer->transport = noise_transport_begin(false, nm->identity_priv,
                                            nm->message_start, NULL, NULL);
    return peer;
}

static struct p2p_node *outbound_peer(struct invite_machine *joiner)
{
    struct net_manager *nm = &joiner->conn.manager;
    zcl_mutex_lock(&nm->cs_nodes);
    struct p2p_node *peer = nm->num_nodes ? nm->nodes[nm->num_nodes - 1] : NULL;
    zcl_mutex_unlock(&nm->cs_nodes);
    return peer;
}

/* Keep the actual loopback TCP and Noise driver. The fixture stands in for
 * the P2P version exchange and dispatches the production pairing frame. */
static bool pump_machine(struct invite_machine *m, struct p2p_node *peer)
{
    if (!peer || platform_socket_wait_readable(peer->socket, 5) != 1)
        return true;
    uint8_t bytes[8192];
    int size = platform_socket_receive(peer->socket, bytes, sizeof(bytes));
    if (size <= 0)
        return false;
    uint8_t *wire = NULL, *plain = NULL;
    size_t wire_len = 0, plain_len = 0;
    zcl_mutex_lock(&peer->cs_recv);
    bool ok = noise_transport_feed(peer->transport, bytes, (size_t)size,
                                 &wire, &wire_len, &plain, &plain_len);
    if (ok && wire_len)
        p2p_node_queue_raw(peer, wire, wire_len);
    if (ok && peer->transport->state == NOISE_ESTABLISHED)
        atomic_store(&peer->state, PEER_HANDSHAKE_COMPLETE);
    zcl_mutex_unlock(&peer->cs_recv);
    if (ok && plain_len)
        ok = plain_len > MSG_HEADER_SIZE &&
             boot_mesh_status_frame(&m->mp, peer, plain + MSG_HEADER_SIZE,
                                    plain_len - MSG_HEADER_SIZE, &m->svc);
    if (plain)
        memory_cleanse(plain, plain_len);
    free(wire);
    free(plain);
    return ok;
}

static void one_param(struct json_value *params, const char *key,
                      const char *value)
{
    struct json_value input;
    json_init(&input);
    json_set_object(&input);
    json_push_kv_str(&input, key, value);
    json_set_array(params);
    json_push_back(params, &input);
    json_free(&input);
}

struct invite_call {
    struct invite_machine *joiner;
    struct json_value params;
    struct json_value *reply;
    _Atomic bool done;
    bool ok;
};

static void *call_join(void *opaque)
{
    struct invite_call *call = opaque;
    call->ok = boot_mesh_invite_test_rpc(&call->joiner->svc, true,
                                        &call->params, call->reply);
    atomic_store(&call->done, true);
    return NULL;
}

static bool mil_run_join(struct invite_machine *issuer, struct invite_machine *joiner,
                     zcl_socket_t listener, struct p2p_node **inbound,
                     const char *token, struct json_value *reply)
{
    struct invite_call call = {.joiner = joiner, .reply = reply};
    json_init(&call.params);
    one_param(&call.params, "token", token);
    pthread_t thread;
    bool started = pthread_create(&thread, NULL, call_join, &call) == 0;
    bool ok = started;
    while (ok && !atomic_load(&call.done)) {
        if (!*inbound)
            *inbound = accept_machine(issuer, listener);
        ok = pump_machine(issuer, *inbound) &&
             pump_machine(joiner, outbound_peer(joiner));
    }
    if (started)
        pthread_join(thread, NULL);
    json_free(&call.params);
    return ok && call.ok;
}

static bool owner_row(struct invite_machine *machine,
                      const struct invite_machine *remote)
{
    struct db_mesh_pairing row[2];
    int64_t now = (int64_t)platform_time_wall_time_t();
    return db_zid_identity_count(&machine->ndb) == 0 &&
           db_mesh_pairing_list_after_checked(&machine->ndb, row, 2, 0) == 1 &&
           row[0].auth_mode == MESH_PAIR_AUTH_OWNER_KEY &&
           row[0].capability_mask == MESH_PAIRING_CAP_STATUS_READ &&
           memcmp(row[0].peer_noise_pubkey, remote->conn.manager.identity_pub, 32) == 0 &&
           mesh_pairing_allows(row, MESH_PAIRING_CAP_STATUS_READ, now);
}

static bool retry_noise(struct invite_machine *issuer, struct invite_machine *joiner,
                        zcl_socket_t listener, struct p2p_node **inbound)
{
    int64_t deadline = platform_time_monotonic_ms() + 10000;
    while (platform_time_monotonic_ms() < deadline) {
        if (!*inbound)
            *inbound = accept_machine(issuer, listener);
        struct p2p_node *peer = outbound_peer(joiner);
        if (!pump_machine(issuer, *inbound) || !pump_machine(joiner, peer))
            return false;
        struct noise_transport_snapshot session;
        if (boot_mesh_redial_snapshot().connected == 1 && peer &&
            p2p_node_noise_snapshot(peer, &session) && session.established)
            return memcmp(session.remote_static, issuer->conn.manager.identity_pub, 32) == 0;
    }
    return false;
}

static bool redial_restarted_listener(struct invite_machine *issuer,
                                     struct invite_machine *joiner,
                                     zcl_socket_t *listener,
                                     struct p2p_node **inbound)
{
    char host[48], endpoint[64];
    uint16_t port;
    if (!platform_socket_local_name(*listener, host, sizeof(host), &port))
        return false;
    struct net_manager *nm = &joiner->conn.manager;
    close_socket(listener);
    p2p_node_free(*inbound);
    *inbound = NULL;
    for (size_t i = 0; i < nm->num_nodes; i++)
        p2p_node_free(nm->nodes[i]);
    nm->num_nodes = 0;
    atomic_bool running = true;
    joiner->svc.running = &running;
    boot_mesh_redial_start(&joiner->svc);
    int64_t offline_deadline = platform_time_monotonic_ms() + 4000;
    while (boot_mesh_redial_snapshot().failures == 0 &&
           platform_time_monotonic_ms() < offline_deadline)
        platform_sleep_ms(10);
    bool ok = boot_mesh_redial_snapshot().failures == 1 &&
              listen_loopback(listener, endpoint, port) &&
              retry_noise(issuer, joiner, *listener, inbound);
    boot_mesh_redial_shutdown();
    joiner->svc.running = NULL;
    return ok && !boot_mesh_redial_snapshot().running &&
           boot_mesh_redial_snapshot().attempts == 2 &&
           nm->num_nodes == 1 && p2p_node_get_ref(nm->nodes[0]) == 1;
}

int mesh_invite_loopback_check(void);
int mesh_invite_loopback_check(void)
{
    int failures = 0;
    struct invite_machine *issuer = calloc(1, sizeof(*issuer));
    struct invite_machine *joiner = calloc(1, sizeof(*joiner));
    zcl_socket_t listener = ZCL_INVALID_SOCKET;
    struct p2p_node *inbound = NULL;
    struct json_value params, issued, reply;
    json_init(&params);
    json_init(&issued);
    json_init(&reply);
    TEST("machine invite: real TCP Noise, reciprocal owner rows, pin and replay") {
        ASSERT(issuer && joiner);
        ASSERT(machine_open(issuer, "issuer"));
        ASSERT(machine_open(joiner, "joiner"));
        char endpoint[64];
        ASSERT(listen_loopback(&listener, endpoint, 0));
        one_param(&params, "endpoint", endpoint);
        ASSERT(boot_mesh_invite_test_rpc(&issuer->svc, false, &params, &issued));
        ASSERT(json_get_bool(json_get(&issued, "ok")));
        const char *token = json_get_str(json_get(&issued, "invite_token"));
        ASSERT(mil_run_join(issuer, joiner, listener, &inbound, "z23pair1:bad", &reply));
        ASSERT_STR_EQ(json_get_str(json_get(&reply, "code")), "INVALID_TOKEN");

        char bad_pin[256];
        ASSERT(strlen(token) > 74 && strlen(token) < sizeof(bad_pin));
        snprintf(bad_pin, sizeof(bad_pin), "%s", token);
        bad_pin[74] = bad_pin[74] == 'a' ? 'b' : 'a';
        ASSERT(mil_run_join(issuer, joiner, listener, &inbound, bad_pin, &reply));
        ASSERT_STR_EQ(json_get_str(json_get(&reply, "code")), "PIN_MISMATCH");
        memory_cleanse(bad_pin, sizeof(bad_pin));
        struct db_mesh_pairing row;
        ASSERT_EQ(db_mesh_pairing_list_after_checked(&issuer->ndb, &row, 1, 0), 0);
        ASSERT_EQ(db_mesh_pairing_list_after_checked(&joiner->ndb, &row, 1, 0), 0);
        p2p_node_free(inbound);
        inbound = NULL;

        ASSERT(mil_run_join(issuer, joiner, listener, &inbound, token, &reply));
        ASSERT(json_get_bool(json_get(&reply, "ok")));
        ASSERT(owner_row(issuer, joiner));
        ASSERT(owner_row(joiner, issuer));
        ASSERT(mil_run_join(issuer, joiner, listener, &inbound, token, &reply));
        ASSERT_STR_EQ(json_get_str(json_get(&reply, "code")), "REDEMPTION_REFUSED");
        ASSERT(owner_row(issuer, joiner));
        ASSERT(owner_row(joiner, issuer));
        ASSERT_EQ(db_mesh_pairing_list_after_checked(&joiner->ndb, &row, 1, 0), 1);
        ASSERT_STR_EQ(row.peer_endpoint, endpoint);
        ASSERT(redial_restarted_listener(issuer, joiner, &listener, &inbound));
    }
    _test_next:
    p2p_node_free(inbound);
    close_socket(&listener);
    if (issuer && issuer->conn_open)
        machine_close(issuer);
    if (joiner && joiner->conn_open)
        machine_close(joiner);
    free(issuer);
    free(joiner);
    json_free(&params);
    json_free(&issued);
    json_free(&reply);
    return failures;
}
