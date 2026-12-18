/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Exercise owner invite redemption across encrypted loopback TCP. */
#include "test/test_core.h"

#include "base/cleanse.h"
#include "base/hex.h"
#include "config/boot_internal.h"
#include "../../../engine/composition/src/boot_mesh_invite_private.h"
#include "config/boot_mesh_drop.h"
#include "config/boot_mesh_status.h"
#include "config/mesh_stream.h"
#include "config/mesh_vpn.h"
#include "config/runtime.h"
#include "crypto/sha256.h"
#include "json/json.h"
#include "models/mesh_pairing.h"
#include "models/zid_identity.h"
#include "net/msgprocessor.h"
#include "net/noise_transport.h"
#include "net/onion_stream.h"
#include "net/onion_v3_address.h"
#include "net/protocol.h"
#include "net/tor_integration.h"
#include "net/v2_identity.h"
#include "net/version.h"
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
    char datadir[256];
    bool conn_open;
};

static bool machine_open_db(struct invite_machine *m, bool persistent)
{
    char path[320];
    snprintf(path, sizeof(path), "%s/node.db", m->datadir);
    return node_db_open(&m->ndb, persistent ? path : ":memory:") &&
           db_service_attach(&m->db, &m->ndb) &&
           db_service_start_test_worker(&m->db);
}

static bool machine_open_store(struct invite_machine *m, const char *name,
                               bool persistent)
{
    char error[160];
    test_make_tmpdir(m->datadir, sizeof(m->datadir), "mesh_invite_loopback", name);
    db_service_init(&m->db);
    struct node_signals signals = {0};
    const struct chain_params *params = chain_params_get();
    m->conn_open = connman_init(&m->conn, params, &signals);
    if (!m->conn_open || !machine_open_db(m, persistent))
        return false;
    struct net_manager *nm = &m->conn.manager;
    if (!v2_identity_load_or_create(m->datadir, nm->identity_priv,
                                    nm->identity_pub, error, sizeof(error)))
        return false;
    nm->noise_enabled = true;
    m->mp.params = params;
    m->mp.net_mgr = nm;
    m->svc.msg_processor = &m->mp;
    m->svc.connman = &m->conn;
    m->svc.runtime.db_service = &m->db;
    m->svc.datadir = m->datadir;
    return true;
}

static bool machine_open(struct invite_machine *m, const char *name)
{
    return machine_open_store(m, name, false);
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
    zcl_mutex_lock(&nm->cs_nodes);
    size_t capacity = nm->nodes_cap ? nm->nodes_cap * 2u : 4u;
    if (nm->num_nodes < nm->nodes_cap) capacity = nm->nodes_cap;
    if (nm->num_nodes == nm->nodes_cap) {
        struct p2p_node **grown = realloc(nm->nodes,
            capacity * sizeof(*nm->nodes));
        if (grown) {
            nm->nodes = grown;
            nm->nodes_cap = capacity;
        }
    }
    if (nm->num_nodes < nm->nodes_cap) {
        nm->nodes[nm->num_nodes++] = peer;
        peer = NULL;
    }
    zcl_mutex_unlock(&nm->cs_nodes);
    if (peer) p2p_node_free(peer);
    return peer ? NULL : nm->nodes[nm->num_nodes - 1u];
}

static struct p2p_node *outbound_peer(struct invite_machine *joiner)
{
    struct net_manager *nm = &joiner->conn.manager;
    zcl_mutex_lock(&nm->cs_nodes);
    struct p2p_node *peer = nm->num_nodes ? nm->nodes[nm->num_nodes - 1] : NULL;
    zcl_mutex_unlock(&nm->cs_nodes);
    return peer;
}

static bool drop_swarm_frame(struct msg_processor *mp, struct p2p_node *node,
                             const uint8_t *payload, size_t payload_len, void *ctx)
{
    struct invite_machine *m = ctx;
    return boot_mesh_status_frame(mp, node, payload, payload_len, &m->svc) ||
        mesh_stream_frame(mp, node, payload, payload_len, &m->svc);
}

static void drop_swarm_tick(struct msg_processor *mp, struct p2p_node *node,
                            void *ctx)
{
    (void)mp;
    (void)node;
    (void)ctx;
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
    if (ok && peer->transport->state == NOISE_ESTABLISHED) {
        peer->version = PROTOCOL_VERSION;
        peer->services |= NODE_ZCL23;
        atomic_store(&peer->state, PEER_HANDSHAKE_COMPLETE);
    }
    zcl_mutex_unlock(&peer->cs_recv);
    if (ok && plain_len) {
        msg_processor_set_zcode_swarm(&m->mp, drop_swarm_frame,
                                      drop_swarm_tick, m);
        ok = p2p_node_receive_bytes(peer, (const char *)plain, plain_len,
                                    m->mp.params->pchMessageStart) &&
            msg_process_messages(&m->mp, peer);
    }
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

static bool mil_run_join_named(struct invite_machine *issuer,
                               struct invite_machine *joiner,
                               zcl_socket_t listener,
                               struct p2p_node **inbound, const char *token,
                               const char *name, struct json_value *reply)
{
    struct invite_call call = {.joiner = joiner, .reply = reply};
    json_init(&call.params);
    struct json_value input;
    json_init(&input);
    json_set_object(&input);
    json_push_kv_str(&input, "token", token);
    if (name)
        json_push_kv_str(&input, "name", name);
    json_set_array(&call.params);
    json_push_back(&call.params, &input);
    json_free(&input);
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

static bool mil_run_join(struct invite_machine *issuer, struct invite_machine *joiner,
                     zcl_socket_t listener, struct p2p_node **inbound,
                     const char *token, struct json_value *reply)
{
    return mil_run_join_named(issuer, joiner, listener, inbound, token, NULL,
                              reply);
}

#define DROP_TEST_BYTES (2u * 65520u + 17u)
static uint8_t drop_payload[DROP_TEST_BYTES];
static uint8_t drop_expected_sha[32];

struct drop_call {
    struct invite_machine *joiner;
    char to[65];
    char path[320];
    struct mesh_drop_result result;
    _Atomic bool done;
    bool ok;
};

static void *drop_send_thread(void *opaque)
{
    struct drop_call *call = opaque;
    enum mesh_drop_result_code code = boot_mesh_drop_send(
        call->to, call->path, &call->result);
    call->ok = code == MESH_DROP_RESULT_OK;
    atomic_store(&call->done, true);
    return NULL;
}

static bool drop_file_write(const char *path)
{
    FILE *file = fopen(path, "wb");
    bool ok = file && fwrite(drop_payload, 1, sizeof(drop_payload), file) ==
        sizeof(drop_payload);
    if (file && fclose(file) != 0) ok = false;
    return ok;
}

static bool drop_file_matches(const char *path)
{
    uint8_t *readback = calloc(1, sizeof(drop_payload));
    FILE *file = fopen(path, "rb");
    bool ok = readback && file && fread(readback, 1, sizeof(drop_payload), file) ==
        sizeof(drop_payload) && fgetc(file) == EOF &&
        memcmp(readback, drop_payload, sizeof(drop_payload)) == 0;
    if (file && fclose(file) != 0) ok = false;
    free(readback);
    return ok;
}

static bool drop_inbox_fields(const struct json_value *inbox,
                              const char **path_out)
{
    const struct json_value *item = json_at(json_get(inbox, "items"), 0);
    const char *path = item ? json_get_str(json_get(item, "path")) : NULL;
    const char *name = item ? json_get_str(json_get(item, "name")) : NULL;
    const char *actual_sha = item ? json_get_str(json_get(item, "sha256")) : NULL;
    char sha[65];
    zcl_hex_encode(drop_expected_sha, 32, sha);
    *path_out = path;
    return json_get_bool(json_get(inbox, "ok")) &&
        json_get_int(json_get(inbox, "total")) == 1 &&
        json_get_int(json_get(inbox, "returned")) == 1 && item && name &&
        actual_sha && strcmp(name, "source.bin") == 0 &&
        strcmp(actual_sha, sha) == 0 &&
        json_get_int(json_get(item, "size")) == (int64_t)sizeof(drop_payload) &&
        path != NULL;
}

static bool drop_inbox_matches(struct invite_machine *machine)
{
    struct json_value inbox;
    json_init(&inbox);
    if (!boot_mesh_drop_test_bind(&machine->svc) ||
        !boot_mesh_drop_inbox_json(&inbox)) return false;
    const char *path = NULL;
    bool ok = drop_inbox_fields(&inbox, &path) && drop_file_matches(path);
    json_free(&inbox);
    return ok;
}

static bool drop_wait_open(void)
{
    for (unsigned i = 0; i < 10000; i++) {
        if (mesh_stream_test_live_count(MESH_DROP_SERVICE_NAME) != 0)
            return true;
        platform_sleep_ms(1); /* real-clock: stream reservation uses kernel thread scheduling; the bounded loop is only a wedge guard */
    }
    return false;
}

static bool drop_pump_all(struct invite_machine *machine)
{
    struct net_manager *nm = &machine->conn.manager;
    struct p2p_node *nodes[32];
    size_t count = 0;
    zcl_mutex_lock(&nm->cs_nodes);
    for (size_t i = 0; i < nm->num_nodes && count < 32; i++) {
        struct p2p_node *peer = nm->nodes[i];
        if (peer && peer->transport && peer->socket != ZCL_INVALID_SOCKET)
            nodes[count++] = peer;
    }
    zcl_mutex_unlock(&nm->cs_nodes);
    if (nm->num_nodes > 32) return false;
    bool ok = true;
    for (size_t i = 0; i < count; i++) {
        socket_send_data(nodes[i]);
        ok = pump_machine(machine, nodes[i]) && ok;
    }
    return ok;
}

static bool drop_run(struct invite_machine *issuer, struct invite_machine *joiner,
                     struct p2p_node *inbound, struct drop_call *call)
{
    (void)inbound;
    struct net_manager *nm = &joiner->conn.manager;
    zcl_mutex_lock(&nm->cs_nodes);
    for (size_t i = 0; i + 1 < nm->num_nodes; i++)
        atomic_store(&nm->nodes[i]->state, PEER_CONNECTED);
    zcl_mutex_unlock(&nm->cs_nodes);
    if (!boot_mesh_drop_test_bind(&joiner->svc)) return false;
    call->joiner = joiner;
    pthread_t thread;
    if (pthread_create(&thread, NULL, drop_send_thread, call) != 0)
        return false;
    bool ok = drop_wait_open();
    while (ok && !atomic_load(&call->done)) {
        ok = boot_mesh_drop_test_bind(&issuer->svc) && drop_pump_all(issuer);
        boot_mesh_drop_test_tick(joiner->conn.manager.identity_pub);
        if (ok)
            ok = boot_mesh_drop_test_bind(&joiner->svc) && drop_pump_all(joiner);
        boot_mesh_drop_test_tick(issuer->conn.manager.identity_pub);
        platform_sleep_ms(1); /* real-clock: pump live TCP and Noise threads; the RPC deadline is the wedge guard */
    }
    pthread_join(thread, NULL);
    if (!call->ok)
        fprintf(stderr, "drop_run refused code=%d text=%s\n",
                call->result.code, call->result.refusal);
    return ok && call->ok && call->result.delivered;
}

static bool owner_row(struct invite_machine *machine,
                      const struct invite_machine *remote,
                      uint64_t expected_mask)
{
    struct db_mesh_pairing row[2];
    int64_t now = (int64_t)platform_time_wall_time_t();
    bool expect_drop = (expected_mask & MESH_PAIRING_CAP_PRIVATE_OBJECT) != 0;
    return db_zid_identity_count(&machine->ndb) == 0 &&
           db_mesh_pairing_list_after_checked(&machine->ndb, row, 2, 0) == 1 &&
           row[0].auth_mode == MESH_PAIR_AUTH_OWNER_KEY &&
           row[0].capability_mask == expected_mask &&
           memcmp(row[0].peer_noise_pubkey, remote->conn.manager.identity_pub, 32) == 0 &&
           mesh_pairing_allows(row, MESH_PAIRING_CAP_STATUS_READ, now) &&
           mesh_pairing_allows(row, MESH_PAIRING_CAP_PRIVATE_OBJECT, now) == expect_drop &&
           !mesh_pairing_allows(row, MESH_PAIRING_CAP_TUNNEL, now);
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
    /* The drop fixtures register accepted nodes in the issuer's manager so
     * drop_pump_all can reach them; the redial teardown must clear that
     * list the same way it clears the joiner's, or the issuer keeps a
     * dangling entry and a stale-EOF row that fails every later pump. */
    struct net_manager *issuer_nm = &issuer->conn.manager;
    for (size_t i = 0; i < issuer_nm->num_nodes; i++)
        p2p_node_free(issuer_nm->nodes[i]);
    issuer_nm->num_nodes = 0;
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

/* Frozen refusal fixtures for the private fleet joining gates. Each one
 * runs on its own machine pair, so a zero pairing-row count is direct
 * proof that the refusal created no authority on either side. */

#define MIL_PREFIX_LEN 9u /* "z23pair1:" before the 64-hex secret */
#define MIL_SECRET_HEX 64u
#define MIL_SECRET_TEXT (MIL_SECRET_HEX + 1u)
#define MIL_REPLY_TEXT 1024u
#define MIL_ONION_PORT 8033u
#define MIL_JOIN_BUDGET_MS 5000

/* The invite token layout is frozen: "z23pair1:" + 64 hex secret + ':' +
 * 64 hex host pin + ':' + canonical endpoint. Extract the secret hex. */
static bool mil_token_secret(const char *token,
                             char secret_hex[MIL_SECRET_TEXT])
{
    if (!token || strlen(token) <= MIL_PREFIX_LEN + MIL_SECRET_HEX ||
        token[MIL_PREFIX_LEN + MIL_SECRET_HEX] != ':')
        return false;
    memcpy(secret_hex, token + MIL_PREFIX_LEN, MIL_SECRET_HEX);
    secret_hex[MIL_SECRET_HEX] = '\0';
    return true;
}

/* Serialize the whole reply and prove the 64-hex invite secret appears
 * nowhere in a refusal diagnostic. Fails closed when the reply does not
 * serialize whole into the buffer. */
static bool mil_reply_hides_secret(const struct json_value *reply,
                                   const char *secret_hex)
{
    char text[MIL_REPLY_TEXT];
    size_t needed = json_write(reply, text, sizeof(text));
    if (needed == 0 || needed >= sizeof(text))
        return false;
    bool hidden = strstr(text, secret_hex) == NULL;
    memory_cleanse(text, sizeof(text));
    return hidden;
}

static bool mil_issue_grant(struct invite_machine *m, const char *endpoint,
                            const char *allow, bool drop,
                            struct json_value *reply)
{
    struct json_value input, params;
    json_init(&input);
    json_init(&params);
    json_set_object(&input);
    json_push_kv_str(&input, "endpoint", endpoint);
    if (allow)
        json_push_kv_str(&input, "allow", allow);
    if (drop)
        json_push_kv_bool(&input, "drop", true);
    json_set_array(&params);
    json_push_back(&params, &input);
    bool ok = boot_mesh_invite_test_rpc(&m->svc, false, &params, reply);
    json_free(&input);
    json_free(&params);
    return ok;
}

/* Issue an invite carrying only string opt-ins; the refusal fixtures
 * never need a boolean grant. */
static bool mil_issue_opts(struct invite_machine *m, const char *endpoint,
                           const char *allow, const char *drop,
                           struct json_value *reply)
{
    struct json_value input, params;
    json_init(&input);
    json_init(&params);
    json_set_object(&input);
    json_push_kv_str(&input, "endpoint", endpoint);
    if (allow)
        json_push_kv_str(&input, "allow", allow);
    if (drop)
        json_push_kv_str(&input, "drop", drop);
    json_set_array(&params);
    json_push_back(&params, &input);
    bool ok = boot_mesh_invite_test_rpc(&m->svc, false, &params, reply);
    json_free(&input);
    json_free(&params);
    return ok;
}

static bool mil_no_pairing_rows(struct invite_machine *issuer,
                                struct invite_machine *joiner)
{
    struct db_mesh_pairing row;
    return db_mesh_pairing_list_after_checked(&issuer->ndb, &row, 1, 0) == 0 &&
           db_mesh_pairing_list_after_checked(&joiner->ndb, &row, 1, 0) == 0;
}

static size_t mil_node_count(struct invite_machine *m)
{
    struct net_manager *nm = &m->conn.manager;
    zcl_mutex_lock(&nm->cs_nodes);
    size_t count = nm->num_nodes;
    zcl_mutex_unlock(&nm->cs_nodes);
    return count;
}

static void refusal_pair_close(struct invite_machine *issuer,
                               struct invite_machine *joiner,
                               zcl_socket_t *listener,
                               struct json_value *issued,
                               struct json_value *reply)
{
    if (issuer && issuer->conn_open)
        machine_close(issuer);
    if (joiner && joiner->conn_open)
        machine_close(joiner);
    free(issuer);
    free(joiner);
    if (listener)
        close_socket(listener);
    json_free(issued);
    json_free(reply);
}

/* Tampered invite secret: the host Noise pin stays intact and one hex
 * digit of the 64-hex secret flips, so the joiner still reaches the
 * issuer over Noise. The issuer must refuse redemption, write no pairing
 * row on either machine, and leave the invite live for the untouched
 * secret to redeem afterwards. */
static int mesh_invite_refusal_tampered(void)
{
    int failures = 0;
    struct invite_machine *issuer = calloc(1, sizeof(*issuer));
    struct invite_machine *joiner = calloc(1, sizeof(*joiner));
    zcl_socket_t listener = ZCL_INVALID_SOCKET;
    struct p2p_node *inbound = NULL;
    struct json_value issued, reply;
    json_init(&issued);
    json_init(&reply);
    TEST("machine invite refusal: tampered secret redeems nothing") {
        ASSERT(issuer && joiner);
        ASSERT(machine_open(issuer, "tamper-issuer"));
        ASSERT(machine_open(joiner, "tamper-joiner"));
        char endpoint[64];
        ASSERT(listen_loopback(&listener, endpoint, 0));
        ASSERT(mil_issue_opts(issuer, endpoint, NULL, NULL, &issued));
        ASSERT(json_get_bool(json_get(&issued, "ok")));
        const char *token = json_get_str(json_get(&issued, "invite_token"));
        char secret_hex[MIL_SECRET_TEXT];
        ASSERT(mil_token_secret(token, secret_hex));
        char tampered[256];
        ASSERT(strlen(token) < sizeof(tampered));
        snprintf(tampered, sizeof(tampered), "%s", token);
        tampered[MIL_PREFIX_LEN] =
            tampered[MIL_PREFIX_LEN] == 'a' ? 'b' : 'a';
        ASSERT(mil_run_join(issuer, joiner, listener, &inbound, tampered,
                            &reply));
        ASSERT_STR_EQ(json_get_str(json_get(&reply, "code")),
                      "REDEMPTION_REFUSED");
        ASSERT(mil_reply_hides_secret(&reply, secret_hex));
        ASSERT(mil_no_pairing_rows(issuer, joiner));
        /* The refused redemption leaves the Noise session live (only
         * PIN_MISMATCH disconnects its node), and a fresh dial to the same
         * endpoint would dedupe back to that node: keep pumping it, exactly
         * like the replay join in the loopback fixture below. */
        ASSERT(mil_run_join(issuer, joiner, listener, &inbound, token, &reply));
        ASSERT(json_get_bool(json_get(&reply, "ok")));
        ASSERT(owner_row(issuer, joiner, MESH_PAIRING_CAP_STATUS_READ));
        ASSERT(owner_row(joiner, issuer, MESH_PAIRING_CAP_STATUS_READ));
        memory_cleanse(tampered, sizeof(tampered));
        memory_cleanse(secret_hex, sizeof(secret_hex));
    }
_test_next:
    refusal_pair_close(issuer, joiner, &listener, &issued, &reply);
    return failures;
}

/* Expired invite: a structurally valid, unconsumed invite whose stored
 * window has passed. The schema CHECKs expires_at>created_at, so both
 * move to the epoch: at redeem time only expires_at>now fails, and the
 * refusal must leave zero pairing rows on either machine. */
static int mesh_invite_refusal_expired(void)
{
    int failures = 0;
    struct invite_machine *issuer = calloc(1, sizeof(*issuer));
    struct invite_machine *joiner = calloc(1, sizeof(*joiner));
    zcl_socket_t listener = ZCL_INVALID_SOCKET;
    struct p2p_node *inbound = NULL;
    struct json_value issued, reply;
    json_init(&issued);
    json_init(&reply);
    TEST("machine invite refusal: expired invite redeems nothing") {
        ASSERT(issuer && joiner);
        ASSERT(machine_open(issuer, "expire-issuer"));
        ASSERT(machine_open(joiner, "expire-joiner"));
        char endpoint[64];
        ASSERT(listen_loopback(&listener, endpoint, 0));
        ASSERT(mil_issue_opts(issuer, endpoint, NULL, NULL, &issued));
        ASSERT(json_get_bool(json_get(&issued, "ok")));
        const char *token = json_get_str(json_get(&issued, "invite_token"));
        const char *hash_hex = json_get_str(json_get(&issued, "invite_hash"));
        char secret_hex[MIL_SECRET_TEXT];
        ASSERT(token && hash_hex && mil_token_secret(token, secret_hex));
        char sql[192];
        snprintf(sql, sizeof(sql),
                 "UPDATE mesh_pair_invites SET created_at=1,expires_at=2 "
                 "WHERE invite_hash=x'%s'", hash_hex);
        ASSERT(node_db_exec(&issuer->ndb, sql));
        ASSERT(mil_run_join(issuer, joiner, listener, &inbound, token, &reply));
        ASSERT_STR_EQ(json_get_str(json_get(&reply, "code")),
                      "REDEMPTION_REFUSED");
        ASSERT(mil_reply_hides_secret(&reply, secret_hex));
        ASSERT(mil_no_pairing_rows(issuer, joiner));
        memory_cleanse(secret_hex, sizeof(secret_hex));
    }
_test_next:
    refusal_pair_close(issuer, joiner, &listener, &issued, &reply);
    return failures;
}

/* Issue-side gates: an unknown capability opt-in, a non-boolean drop and
 * a Noise-disabled node each refuse before any invite is created, no
 * refusal echoes the secret of an already-issued invite, and the noise
 * switch restores cleanly. */
static int mesh_invite_refusal_issue_gates(void)
{
    int failures = 0;
    struct invite_machine *issuer = calloc(1, sizeof(*issuer));
    struct json_value issued, reply;
    json_init(&issued);
    json_init(&reply);
    TEST("machine invite refusal: capability, drop and noise gates") {
        ASSERT(issuer);
        ASSERT(machine_open(issuer, "gates-issuer"));
        const char *endpoint = "127.0.0.1:8033";
        ASSERT(mil_issue_opts(issuer, endpoint, NULL, NULL, &issued));
        ASSERT(json_get_bool(json_get(&issued, "ok")));
        const char *token = json_get_str(json_get(&issued, "invite_token"));
        char secret_hex[MIL_SECRET_TEXT];
        ASSERT(mil_token_secret(token, secret_hex));
        ASSERT(mil_issue_opts(issuer, endpoint, "shell", NULL, &reply));
        ASSERT_STR_EQ(json_get_str(json_get(&reply, "code")),
                      "CAPABILITY_UNAVAILABLE");
        ASSERT(mil_reply_hides_secret(&reply, secret_hex));
        ASSERT(mil_issue_opts(issuer, endpoint, NULL, "yes", &reply));
        ASSERT_STR_EQ(json_get_str(json_get(&reply, "code")), "INVALID_DROP");
        ASSERT(mil_reply_hides_secret(&reply, secret_hex));
        struct db_mesh_pairing row;
        ASSERT_EQ(db_mesh_pairing_list_after_checked(&issuer->ndb, &row, 1, 0),
                  0);
        issuer->conn.manager.noise_enabled = false;
        ASSERT(mil_issue_opts(issuer, endpoint, NULL, NULL, &reply));
        ASSERT_STR_EQ(json_get_str(json_get(&reply, "code")), "UNAVAILABLE");
        ASSERT(mil_reply_hides_secret(&reply, secret_hex));
        issuer->conn.manager.noise_enabled = true;
        ASSERT(mil_issue_opts(issuer, endpoint, NULL, NULL, &reply));
        ASSERT(json_get_bool(json_get(&reply, "ok")));
        memory_cleanse(secret_hex, sizeof(secret_hex));
    }
_test_next:
    refusal_pair_close(issuer, NULL, NULL, &issued, &reply);
    return failures;
}

/* Onion endpoint with no Tor runtime: the joiner must receive a bounded,
 * actionable refusal, create no pairing row, attempt no clearnet TCP
 * (zero nodes in its manager), and fail closed at the Tor availability
 * gate instead of spending the onion dial budget. */
static int mesh_invite_refusal_onion(void)
{
    int failures = 0;
    struct invite_machine *issuer = calloc(1, sizeof(*issuer));
    struct invite_machine *joiner = calloc(1, sizeof(*joiner));
    struct json_value issued, reply;
    json_init(&issued);
    json_init(&reply);
    TEST("machine invite refusal: onion invite fails closed without Tor") {
        ASSERT(issuer && joiner);
        ASSERT(machine_open(issuer, "onion-issuer"));
        ASSERT(machine_open(joiner, "onion-joiner"));
        ASSERT(!tor_integration_is_enabled());
        char host[ONION_V3_ADDRESS_LEN + 1];
        char endpoint[MESH_PAIRING_ENDPOINT_SIZE];
        ASSERT(onion_v3_address_from_pubkey(
            issuer->conn.manager.identity_pub, host));
        snprintf(endpoint, sizeof(endpoint), "%s:%u", host, MIL_ONION_PORT);
        ASSERT(mil_issue_opts(issuer, endpoint, NULL, NULL, &issued));
        ASSERT(json_get_bool(json_get(&issued, "ok")));
        ASSERT_STR_EQ(json_get_str(json_get(&issued, "host_endpoint")),
                      endpoint);
        const char *token = json_get_str(json_get(&issued, "invite_token"));
        char secret_hex[MIL_SECRET_TEXT];
        ASSERT(mil_token_secret(token, secret_hex));
        struct json_value params;
        json_init(&params);
        one_param(&params, "token", token);
        int64_t started = platform_time_monotonic_ms();
        bool called = boot_mesh_invite_test_rpc(&joiner->svc, true, &params,
                                                &reply);
        int64_t elapsed = platform_time_monotonic_ms() - started;
        json_free(&params);
        ASSERT(called);
        ASSERT(!json_get_bool(json_get(&reply, "ok")));
        ASSERT_STR_EQ(json_get_str(json_get(&reply, "code")),
                      "HOST_UNREACHABLE");
        const char *message = json_get_str(json_get(&reply, "message"));
        ASSERT(message && message[0] != '\0');
        ASSERT(mil_reply_hides_secret(&reply, secret_hex));
        ASSERT(elapsed < MIL_JOIN_BUDGET_MS);
        struct onion_last_dial dial;
        onion_stream_get_last_dial(&dial);
        ASSERT_STR_EQ(dial.target, endpoint);
        ASSERT(strcmp(dial.result, "tor_not_running") == 0 ||
               strcmp(dial.result, "stub_build") == 0);
        ASSERT_EQ(mil_node_count(joiner), (size_t)0);
        ASSERT(mil_no_pairing_rows(issuer, joiner));
        memory_cleanse(secret_hex, sizeof(secret_hex));
    }
_test_next:
    refusal_pair_close(issuer, joiner, NULL, &issued, &reply);
    return failures;
}

static int mesh_invite_allow_compile_check(void)
{
    int failures = 0;
    struct invite_machine *issuer = calloc(1, sizeof(*issuer));
    struct json_value reply;
    json_init(&reply);
    TEST("machine invite: --allow accepts compile and tunnel,compile combos") {
        ASSERT(issuer);
        ASSERT(machine_open(issuer, "allow-issuer"));
        const char *ep = "127.0.0.1:8033";
        static const struct {
            const char *allow;
            bool drop;
            int64_t mask;
            const char *text;
        } valid[] = {
            {NULL, false, 1, "status_read"},
            {"tunnel", false, 17, "status_read+tunnel"},
            {"compile", false, 65, "status_read+compile"},
            {"tunnel,compile", false, 81, "status_read+tunnel+compile"},
            {"compile,tunnel", false, 81, "status_read+tunnel+compile"},
            {NULL, true, 33, "status_read+private_object"},
            {"tunnel", true, 49, "status_read+tunnel+private_object"},
            {"compile", true, 97, "status_read+compile+private_object"},
            {"tunnel,compile", true, 113, "status_read+tunnel+compile+private_object"},
        };
        for (size_t i = 0; i < sizeof(valid) / sizeof(valid[0]); i++) {
            ASSERT(mil_issue_grant(issuer, ep, valid[i].allow, valid[i].drop, &reply));
            ASSERT(json_get_bool(json_get(&reply, "ok")));
            ASSERT_EQ(json_get_int(json_get(&reply, "capability_mask")), valid[i].mask);
            ASSERT_STR_EQ(json_get_str(json_get(&reply, "capability")), valid[i].text);
        }
        static const char *const bad_allow[] = {
            "", "shell", "tunnel,shell", "tunnel,tunnel", "compile,compile",
            "tunnel,", ",compile", "tunnel,,compile", "tunnel, compile",
        };
        for (size_t i = 0; i < sizeof(bad_allow) / sizeof(bad_allow[0]); i++) {
            ASSERT(mil_issue_opts(issuer, ep, bad_allow[i], NULL, &reply));
            ASSERT(!json_get_bool(json_get(&reply, "ok")));
            ASSERT_STR_EQ(json_get_str(json_get(&reply, "code")),
                          "CAPABILITY_UNAVAILABLE");
            const char *msg = json_get_str(json_get(&reply, "message"));
            ASSERT(msg && strstr(msg, "tunnel") && strstr(msg, "compile"));
        }
    }
_test_next:
    if (issuer && issuer->conn_open)
        machine_close(issuer);
    free(issuer);
    json_free(&reply);
    return failures;
}

static int mesh_invite_join_auto_name_check(void)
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

    TEST("machine invite: join --name assigns MagicDNS alias atomically") {
        ASSERT(issuer && joiner);
        ASSERT(machine_open(issuer, "name-issuer"));
        ASSERT(machine_open(joiner, "name-joiner"));
        app_runtime_set_current(&joiner->svc.runtime);
        mesh_vpn_wire(&joiner->svc);

        struct json_value bad_in;
        json_init(&bad_in);
        json_set_object(&bad_in);
        json_push_kv_str(&bad_in, "token", "z23pair1:bad");
        json_push_kv_int(&bad_in, "name", 42);
        json_set_array(&params);
        json_push_back(&params, &bad_in);
        json_free(&bad_in);
        ASSERT(boot_mesh_invite_test_rpc(&joiner->svc, true, &params, &reply));
        ASSERT_STR_EQ(json_get_str(json_get(&reply, "code")), "INVALID_NAME");

        char endpoint[64];
        ASSERT(listen_loopback(&listener, endpoint, 0));
        ASSERT(mil_issue_grant(issuer, endpoint, NULL, false, &issued));
        const char *token = json_get_str(json_get(&issued, "invite_token"));
        ASSERT(token && token[0]);

        ASSERT(mil_run_join_named(issuer, joiner, listener, &inbound, token,
                                  "alpha.z23", &reply));
        ASSERT(json_get_bool(json_get(&reply, "ok")));
        ASSERT_STR_EQ(json_get_str(json_get(&reply, "alias")), "alpha");
        struct mesh_overlay_table loaded;
        ASSERT(mesh_vpn_load_overlay_table(&loaded));
        bool ambiguous = false;
        const struct mesh_overlay_entry *hit =
            mesh_overlay_resolve(&loaded, "alpha.z23", &ambiguous);
        ASSERT(hit != NULL && !ambiguous);
        ASSERT_STR_EQ(hit->alias, "alpha");
        PASS();
    } _test_next:;

    mesh_vpn_shutdown();
    app_runtime_set_current(NULL);
    inbound = NULL;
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

static int mesh_invite_refusal_check(void)
{
    int failures = mesh_invite_refusal_tampered();
    failures += mesh_invite_refusal_expired();
    failures += mesh_invite_refusal_issue_gates();
    failures += mesh_invite_allow_compile_check();
    failures += mesh_invite_refusal_onion();
    failures += mesh_invite_join_auto_name_check();
    return failures;
}

int mesh_invite_loopback_check(void);
int mesh_invite_loopback_check(void)
{
    int failures = mesh_invite_refusal_check();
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
        ASSERT(machine_open_store(issuer, "issuer", true));
        ASSERT(machine_open(joiner, "joiner"));
        char endpoint[64];
        ASSERT(listen_loopback(&listener, endpoint, 0));
        struct json_value invite_input;
        json_init(&invite_input);
        json_set_object(&invite_input);
        json_push_kv_str(&invite_input, "endpoint", endpoint);
        json_push_kv_bool(&invite_input, "drop", true);
        json_set_array(&params);
        json_push_back(&params, &invite_input);
        json_free(&invite_input);
        ASSERT(boot_mesh_invite_test_rpc(&issuer->svc, false, &params, &issued));
        ASSERT(json_get_bool(json_get(&issued, "ok")));
        const char *token = json_get_str(json_get(&issued, "invite_token"));
        char secret_hex[MIL_SECRET_TEXT];
        ASSERT(mil_token_secret(token, secret_hex));
        ASSERT(mil_run_join(issuer, joiner, listener, &inbound, "z23pair1:bad", &reply));
        ASSERT_STR_EQ(json_get_str(json_get(&reply, "code")), "INVALID_TOKEN");
        ASSERT(mil_reply_hides_secret(&reply, secret_hex));

        char bad_pin[256];
        ASSERT(strlen(token) > 74 && strlen(token) < sizeof(bad_pin));
        snprintf(bad_pin, sizeof(bad_pin), "%s", token);
        bad_pin[74] = bad_pin[74] == 'a' ? 'b' : 'a';
        ASSERT(mil_run_join(issuer, joiner, listener, &inbound, bad_pin, &reply));
        ASSERT_STR_EQ(json_get_str(json_get(&reply, "code")), "PIN_MISMATCH");
        ASSERT(mil_reply_hides_secret(&reply, secret_hex));
        memory_cleanse(bad_pin, sizeof(bad_pin));
        struct db_mesh_pairing row;
        ASSERT_EQ(db_mesh_pairing_list_after_checked(&issuer->ndb, &row, 1, 0), 0);
        ASSERT_EQ(db_mesh_pairing_list_after_checked(&joiner->ndb, &row, 1, 0), 0);
        inbound = NULL;

        ASSERT(mil_run_join(issuer, joiner, listener, &inbound, token, &reply));
        ASSERT(json_get_bool(json_get(&reply, "ok")));
        ASSERT_EQ(json_get_int(json_get(&reply, "capability_mask")),
                  (int64_t)MESH_PAIRING_CAP_STATUS_READ);
        ASSERT_STR_EQ(json_get_str(json_get(&reply, "capability")), "status_read");
        ASSERT_EQ(json_get_int(json_get(&reply, "remote_capability_mask")),
                  (int64_t)(MESH_PAIRING_CAP_STATUS_READ |
                            MESH_PAIRING_CAP_PRIVATE_OBJECT));
        ASSERT(owner_row(issuer, joiner,
                         MESH_PAIRING_CAP_STATUS_READ |
                             MESH_PAIRING_CAP_PRIVATE_OBJECT));
        ASSERT(owner_row(joiner, issuer, MESH_PAIRING_CAP_STATUS_READ));
        ASSERT(mil_run_join(issuer, joiner, listener, &inbound, token, &reply));
        ASSERT_STR_EQ(json_get_str(json_get(&reply, "code")), "REDEMPTION_REFUSED");
        ASSERT(mil_reply_hides_secret(&reply, secret_hex));
        memory_cleanse(secret_hex, sizeof(secret_hex));
        ASSERT(owner_row(issuer, joiner,
                         MESH_PAIRING_CAP_STATUS_READ |
                             MESH_PAIRING_CAP_PRIVATE_OBJECT));
        ASSERT(owner_row(joiner, issuer, MESH_PAIRING_CAP_STATUS_READ));
        ASSERT_EQ(db_mesh_pairing_list_after_checked(&joiner->ndb, &row, 1, 0), 1);
        ASSERT_STR_EQ(row.peer_endpoint, endpoint);
        ASSERT(redial_restarted_listener(issuer, joiner, &listener, &inbound));

        for (size_t i = 0; i < sizeof(drop_payload); i++)
            drop_payload[i] = (uint8_t)(i * 37u + 11u);
        struct sha256_ctx sha;
        sha256_init(&sha);
        sha256_write(&sha, drop_payload, sizeof(drop_payload));
        sha256_finalize(&sha, drop_expected_sha);
        struct drop_call delivered = {0};
        ASSERT_EQ(db_mesh_pairing_list_after_checked(&joiner->ndb, &row, 1, 0), 1);
        snprintf(delivered.to, sizeof(delivered.to), "%s", row.pairing_id);
        snprintf(delivered.path, sizeof(delivered.path), "%s/source.bin",
                 joiner->datadir);
        ASSERT(drop_file_write(delivered.path));
        ASSERT(drop_run(issuer, joiner, inbound, &delivered));
        char expected_hex[65];
        zcl_hex_encode(drop_expected_sha, 32, expected_hex);
        ASSERT_STR_EQ(delivered.result.sha256, expected_hex);
        ASSERT_EQ(delivered.result.size, sizeof(drop_payload));
        ASSERT(boot_mesh_drop_test_bind(&issuer->svc));
        ASSERT(drop_inbox_matches(issuer));
        mesh_stream_test_reset();

        struct mesh_drop_result unknown;
        ASSERT(boot_mesh_drop_test_bind(&joiner->svc));
        ASSERT_EQ(boot_mesh_drop_send("@00", delivered.path, &unknown),
                  MESH_DROP_RESULT_NOT_PAIRED);
        ASSERT_EQ(db_mesh_pairing_list_after_checked(&issuer->ndb, &row, 1, 0), 1);
        int64_t revoked_at = (int64_t)platform_time_wall_time_t();
        ASSERT(db_mesh_pairing_revoke(&issuer->ndb, row.pairing_id, revoked_at));
        struct drop_call refused = {0};
        snprintf(refused.to, sizeof(refused.to), "%s", delivered.to);
        snprintf(refused.path, sizeof(refused.path), "%s", delivered.path);
        ASSERT(!drop_run(issuer, joiner, inbound, &refused));
        ASSERT_EQ(refused.result.code, MESH_DROP_RESULT_REFUSED);
        ASSERT_STR_EQ(refused.result.refusal,
                      mesh_stream_refusal_string(MESH_STREAM_REFUSED_PEER_UNPAIRED));
        ASSERT(boot_mesh_drop_test_bind(&issuer->svc));
        ASSERT(drop_inbox_matches(issuer));

        /* The sender still knows the endpoint. A fresh transport must not
         * restore receiver authority after the receiver reopens its store. */
        boot_mesh_drop_test_bind(NULL);
        mesh_stream_test_reset();
        db_service_stop(&issuer->db);
        node_db_close(&issuer->ndb);
        ASSERT(machine_open_db(issuer, true));
        struct db_mesh_pairing saved;
        ASSERT(db_mesh_pairing_find(&issuer->ndb, row.pairing_id, &saved));
        ASSERT_EQ(saved.revoked_at, revoked_at);
        ASSERT_EQ(saved.revocation_generation, row.revocation_generation + 1);
        ASSERT(owner_row(joiner, issuer, MESH_PAIRING_CAP_STATUS_READ));
        ASSERT(redial_restarted_listener(issuer, joiner, &listener, &inbound));
        struct drop_call retried = {0};
        snprintf(retried.to, sizeof(retried.to), "%s", delivered.to);
        snprintf(retried.path, sizeof(retried.path), "%s", delivered.path);
        ASSERT(!drop_run(issuer, joiner, inbound, &retried));
        ASSERT_EQ(retried.result.code, MESH_DROP_RESULT_REFUSED);
        ASSERT_STR_EQ(retried.result.refusal, refused.result.refusal);
        ASSERT(drop_inbox_matches(issuer));
    }
    _test_next:
    boot_mesh_drop_test_bind(NULL);
    boot_mesh_drop_shutdown();
    mesh_stream_test_reset();
    inbound = NULL;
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
