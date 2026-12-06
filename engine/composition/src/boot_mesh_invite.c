/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Issue and redeem single-use owner invites over pinned Noise. */
#include "boot_mesh_invite_private.h"

#include "boot_mesh_status_internal.h"
#include "base/cleanse.h"
#include "base/hex.h"
#include "base/serialize_le.h"
#include "config/boot_internal.h"
#include "config/db_service.h"
#include "crypto/sha3.h"
#include "json/json.h"
#include "net/net.h"
#include "net/netbase.h"
#include "net/onion_stream.h"
#include "net/tor_integration.h"
#include "platform/rng.h"
#include "platform/time_compat.h"
#include "services/mesh_pairing_service.h"
#include "services/p2p_node_noise.h"

#include <stdatomic.h>
#include <stdio.h>
#include <string.h>

#define INVITE_PREFIX "z23pair1:"
#define INVITE_PREFIX_LEN (sizeof(INVITE_PREFIX) - 1u)
#define ENDPOINT_SIZE (NET_ADDR_STR_MAX + 9u)
#define TOKEN_SIZE (INVITE_PREFIX_LEN + 130u + ENDPOINT_SIZE)
#define INVITE_TTL 900
#define JOIN_NOISE_WAIT_MS INT64_C(5000)
#define JOIN_REPLY_WAIT_MS INT64_C(4000)
#define JOIN_ONION_DIAL_MS 20000
#define JOIN_DIRECT_DIAL_MS 3000
#define NONCE_SIZE 32u
#define REQUEST_FIXED (NONCE_SIZE + 32u)
#define LABEL_MAX 64u
#define REPLY_OK NONCE_SIZE
#define REPLY_ID (REPLY_OK + 1u)
#define REPLY_EXPIRY (REPLY_ID + MESH_PAIRING_ID_HEX)
#define REPLY_CAP (REPLY_EXPIRY + 8u)
#define REPLY_SIZE (REPLY_CAP + 1u)

struct invite_token {
    struct net_address endpoint;
    uint8_t host[32];
    uint8_t secret[32];
};

struct invite_exchange {
    const struct p2p_node *peer;
    struct noise_transport_snapshot session;
    uint8_t nonce[NONCE_SIZE];
    uint8_t reply[REPLY_SIZE];
    bool received;
};

/* One local owner operation at a time. The short lock covers memory copies
 * only. The network callback and RPC never wait with it held. */
static atomic_flag join_busy = ATOMIC_FLAG_INIT;
static atomic_flag exchange_lock = ATOMIC_FLAG_INIT;
static struct invite_exchange exchange;

static void exchange_enter(void)
{
    while (atomic_flag_test_and_set_explicit(&exchange_lock, memory_order_acquire))
        ;
}

static void exchange_leave(void)
{
    atomic_flag_clear_explicit(&exchange_lock, memory_order_release);
}

static bool endpoint_parse(const char *text, struct net_address *endpoint,
                           char canonical[ENDPOINT_SIZE])
{
    if (!text || !*text || strlen(text) >= ENDPOINT_SIZE ||
        strspn(text, "0123456789abcdefghijklmnopqrstuvwxyz"
                     "ABCDEFGHIJKLMNOPQRSTUVWXYZ.[]:") != strlen(text))
        return false;
    if (!lookup_numeric(text, &endpoint->svc, 0) || !endpoint->svc.port ||
        !net_addr_is_valid(&endpoint->svc.addr))
        return false;
    int n = net_service_to_string(&endpoint->svc, canonical, ENDPOINT_SIZE);
    return n > 0 && (size_t)n < ENDPOINT_SIZE;
}

static bool token_keys(const char *text, struct invite_token *token)
{
    char hex[65];
    memcpy(hex, text, 64);
    hex[64] = '\0';
    bool ok = zcl_hex_decode_lower(hex, token->secret, 32);
    memory_cleanse(hex, sizeof(hex));
    memcpy(hex, text + 65, 64);
    return ok && zcl_hex_decode_lower(hex, token->host, 32);
}

static bool token_decode(const char *text, struct invite_token *token)
{
    if (!text || strlen(text) <= INVITE_PREFIX_LEN + 130u ||
        strlen(text) >= TOKEN_SIZE ||
        strncmp(text, INVITE_PREFIX, INVITE_PREFIX_LEN) != 0)
        return false;
    const char *fields = text + INVITE_PREFIX_LEN;
    char canonical[ENDPOINT_SIZE];
    return fields[64] == ':' && fields[129] == ':' &&
           endpoint_parse(fields + 130, &token->endpoint, canonical) &&
           strcmp(fields + 130, canonical) == 0 && token_keys(fields, token);
}

static struct net_manager *invite_manager(struct boot_svc_ctx *svc)
{
    if (!svc || !svc->msg_processor || !svc->connman)
        return NULL;
    struct net_manager *nm = svc->msg_processor->net_mgr;
    return nm && nm->noise_enabled ? nm : NULL;
}

static bool invite_refuse(struct json_value *out, const char *code,
                          const char *message)
{
    json_set_object(out);
    json_push_kv_bool(out, "ok", false);
    json_push_kv_str(out, "code", code);
    json_push_kv_str(out, "message", message);
    return true;
}

static void invite_render(struct json_value *out, const char *endpoint,
                          const uint8_t host[32], const uint8_t secret[32],
                          const uint8_t hash[32], int64_t expires)
{
    char token[TOKEN_SIZE] = INVITE_PREFIX;
    char *fields = token + INVITE_PREFIX_LEN;
    char host_hex[65], hash_hex[65];
    char next[TOKEN_SIZE + sizeof("z23 pair join --token ")];
    zcl_hex_encode(secret, 32, fields);
    zcl_hex_encode(host, 32, host_hex);
    zcl_hex_encode(hash, 32, hash_hex);
    snprintf(fields + 64, sizeof(token) - INVITE_PREFIX_LEN - 64,
             ":%s:%s", host_hex, endpoint);
    snprintf(next, sizeof(next), "z23 pair join --token %s", token);
    json_set_object(out);
    json_push_kv_bool(out, "ok", true);
    json_push_kv_str(out, "invite_token", token);
    json_push_kv_str(out, "invite_hash", hash_hex);
    json_push_kv_str(out, "host_noise_pubkey", host_hex);
    json_push_kv_str(out, "host_endpoint", endpoint);
    json_push_kv_int(out, "expires_at", expires);
    json_push_kv_str(out, "capability", "status_read");
    json_push_kv_str(out, "next", next);
    memory_cleanse(next, sizeof(next));
    memory_cleanse(token, sizeof(token));
}

static const struct json_value *invite_input(const struct json_value *params)
{
    const struct json_value *in = params && json_size(params) ? json_at(params, 0) : NULL;
    return in && in->type == JSON_OBJ ? in : NULL;
}

static bool issuer_endpoint(const struct json_value *value,
                            char canonical[ENDPOINT_SIZE])
{
    char default_endpoint[ENDPOINT_SIZE];
    const char *text = value ? json_get_str(value) : NULL;
    if (!value) {
        const char *onion = tor_integration_get_onion_address();
        struct tor_onion_port_map map;
        tor_integration_port_map_snapshot(&map);
        if (!onion || !map.p2p_route_installed)
            return false;
        snprintf(default_endpoint, sizeof(default_endpoint), "%s:%u",
                 onion, (unsigned)map.p2p_virtual_port);
        text = default_endpoint;
    }
    struct net_address endpoint = {0};
    return endpoint_parse(text, &endpoint, canonical);
}

static bool invite_issue(struct boot_svc_ctx *svc, const struct json_value *params,
                         struct json_value *out)
{
    struct net_manager *nm = invite_manager(svc);
    struct node_db *ndb = boot_node_db(svc);
    if (!nm || !ndb || !ndb->open)
        return invite_refuse(out, "UNAVAILABLE", "Start a node with Noise enabled.");
    const struct json_value *in = invite_input(params);
    char endpoint[ENDPOINT_SIZE];
    if (!issuer_endpoint(in ? json_get(in, "endpoint") : NULL, endpoint))
        return invite_refuse(out, "ENDPOINT_REQUIRED",
                             "Supply a reachable numeric or onion endpoint with a port.");
    int64_t now = (int64_t)platform_time_wall_time_t();
    uint8_t secret[32], hash[32];
    bool issued = mesh_pairing_owner_invite_create(ndb, nm->identity_pub,
        MESH_PAIRING_CAP_STATUS_READ, INVITE_TTL, now, secret, hash);
    if (issued)
        invite_render(out, endpoint, nm->identity_pub, secret, hash, now + INVITE_TTL);
    memory_cleanse(secret, sizeof(secret));
    return issued || invite_refuse(out, "INVITE_UNAVAILABLE", "Could not save a pairing invite.");
}

static bool label_valid(const char *label, size_t length)
{
    if (length > LABEL_MAX)
        return false;
    for (size_t i = 0; i < length; i++)
        if ((unsigned char)label[i] < 0x20 || (unsigned char)label[i] > 0x7e)
            return false;
    return true;
}

static void bmi_reply_encode(uint8_t reply[REPLY_SIZE],
                         const struct db_mesh_pairing *row)
{
    reply[REPLY_OK] = 1;
    memcpy(reply + REPLY_ID, row->pairing_id, MESH_PAIRING_ID_HEX);
    zcl_write_u64_le(reply + REPLY_EXPIRY, (uint64_t)row->expires_at);
    reply[REPLY_CAP] = (uint8_t)row->capability_mask;
}

static void invite_redeem(struct msg_processor *mp, struct p2p_node *peer,
                          const struct noise_transport_snapshot *session,
                          const uint8_t *wire, size_t size, struct node_db *ndb)
{
    if (size < REQUEST_FIXED || size > REQUEST_FIXED + LABEL_MAX)
        return;
    size_t length = size - REQUEST_FIXED;
    const char *wire_label = (const char *)wire + REQUEST_FIXED;
    if (!label_valid(wire_label, length))
        return;
    char label[LABEL_MAX + 1u] = {0};
    memcpy(label, wire_label, length);
    uint8_t reply[REPLY_SIZE] = {0};
    memcpy(reply, wire, NONCE_SIZE);
    const uint8_t *local = mp->net_mgr->identity_pub;
    struct db_mesh_pairing row;
    int64_t now = (int64_t)platform_time_wall_time_t();
    if (memcmp(local, session->remote_static, 32) != 0 &&
        mesh_pairing_owner_invite_accept(ndb, wire + NONCE_SIZE, local,
                                         session->remote_static, label, now, &row))
        bmi_reply_encode(reply, &row);
    (void)mesh_status_send(mp, peer, MESH_INVITE_REPLY, reply, sizeof(reply));
}

static void exchange_receive(const struct p2p_node *peer,
                             const struct noise_transport_snapshot *session,
                             const uint8_t *wire)
{
    exchange_enter();
    if (exchange.peer == peer && !exchange.received &&
        session->connection_serial == exchange.session.connection_serial &&
        memcmp(session->transcript_hash, exchange.session.transcript_hash, 32) == 0 &&
        memcmp(session->remote_static, exchange.session.remote_static, 32) == 0 &&
        memcmp(wire, exchange.nonce, NONCE_SIZE) == 0) {
        memcpy(exchange.reply, wire, REPLY_SIZE);
        exchange.received = true;
    }
    exchange_leave();
}

void boot_mesh_invite_frame(struct msg_processor *mp, struct p2p_node *peer,
                            uint8_t kind, const uint8_t *wire, size_t size,
                            struct boot_svc_ctx *svc)
{
    struct noise_transport_snapshot session;
    if (!mp || !mp->net_mgr || !p2p_node_noise_snapshot(peer, &session))
        return;
    if (kind == MESH_INVITE_REDEEM)
        invite_redeem(mp, peer, &session, wire, size, boot_node_db(svc));
    if (kind == MESH_INVITE_REPLY && size == REPLY_SIZE)
        exchange_receive(peer, &session, wire);
}

static struct p2p_node *join_dial(struct net_manager *nm,
                                  const struct net_address *target,
                                  bool *created)
{
    struct net_address endpoint = *target;
    if (!netbase_clearnet_dial_allowed(&endpoint.svc))
        return NULL;
    zcl_socket_t sock = ZCL_INVALID_SOCKET;
    bool connected = net_addr_is_tor(&endpoint.svc.addr)
        ? onion_stream_connect(&endpoint.svc, &sock, JOIN_ONION_DIAL_MS)
        : connect_socket_directly(&endpoint.svc, &sock, JOIN_DIRECT_DIAL_MS);
    if (!connected)
        return NULL;
    endpoint.nServices |= NODE_NOISE_HYBRID;
    return connect_node_from_socket(nm, &endpoint, NULL, sock, created);
}

static bool join_session(struct p2p_node *peer,
                         struct noise_transport_snapshot *session)
{
    int64_t deadline = platform_time_monotonic_ms() + JOIN_NOISE_WAIT_MS;
    while (!peer->disconnect && platform_time_monotonic_ms() < deadline) {
        if (atomic_load_explicit(&peer->state, memory_order_acquire) >=
            PEER_HANDSHAKE_COMPLETE)
            return p2p_node_noise_snapshot(peer, session);
        platform_sleep_ms(25);
    }
    return false;
}

static bool exchange_wait(int64_t deadline, uint8_t reply[REPLY_SIZE])
{
    while (platform_time_monotonic_ms() < deadline) {
        exchange_enter();
        bool received = exchange.received;
        if (received)
            memcpy(reply, exchange.reply, REPLY_SIZE);
        exchange_leave();
        if (received)
            return true;
        platform_sleep_ms(25);
    }
    return false;
}

static bool join_exchange(struct msg_processor *mp, struct p2p_node *peer,
                          const struct noise_transport_snapshot *session,
                          const struct invite_token *token, const char *label,
                          uint8_t reply[REPLY_SIZE])
{
    uint8_t request[REQUEST_FIXED + LABEL_MAX];
    if (!rng_host_fill(request, NONCE_SIZE))
        return false;
    exchange_enter();
    exchange.peer = peer;
    exchange.session = *session;
    memcpy(exchange.nonce, request, NONCE_SIZE);
    exchange_leave();

    size_t length = strlen(label);
    memcpy(request + NONCE_SIZE, token->secret, sizeof(token->secret));
    memcpy(request + REQUEST_FIXED, label, length);
    bool sent = mesh_status_send(mp, peer, MESH_INVITE_REDEEM, request,
                                 REQUEST_FIXED + length);
    memory_cleanse(request, sizeof(request));
    bool received = sent && exchange_wait(platform_time_monotonic_ms() + JOIN_REPLY_WAIT_MS, reply);
    exchange_enter();
    memset(&exchange, 0, sizeof(exchange));
    exchange_leave();
    return received;
}

static bool join_reply_expiry(const uint8_t reply[REPLY_SIZE],
                              int64_t now, int64_t *expires)
{
    char pairing_id[65] = {0};
    memcpy(pairing_id, reply + REPLY_ID, MESH_PAIRING_ID_HEX);
    if (reply[REPLY_OK] != 1 || reply[REPLY_CAP] != MESH_PAIRING_CAP_STATUS_READ ||
        strspn(pairing_id, "0123456789abcdef") != MESH_PAIRING_ID_HEX)
        return false;
    uint64_t expiry = zcl_read_u64_le(reply + REPLY_EXPIRY);
    if (now <= 0 || expiry <= (uint64_t)now || expiry > INT64_MAX ||
        expiry - (uint64_t)now > MESH_PAIRING_MAX_LIFETIME_SECONDS + 300u)
        return false;
    *expires = (int64_t)expiry;
    return true;
}

static bool join_insert(struct node_db *ndb, void *ctx)
{
    struct node_db_status status;
    node_db_get_status(ndb, &status);
    return !status.tx_open && db_mesh_pairing_insert(ndb, ctx);
}

static bool join_save(struct db_service *dbsvc, const uint8_t local[32],
                      const uint8_t host[32], const uint8_t reply[REPLY_SIZE],
                      struct json_value *out)
{
    struct db_mesh_pairing row = {
        .auth_mode = MESH_PAIR_AUTH_OWNER_KEY,
        .capability_mask = MESH_PAIRING_CAP_STATUS_READ,
        .delegation_sequence = 1,
        .paired_at = (int64_t)platform_time_wall_time_t(),
    };
    if (!join_reply_expiry(reply, row.paired_at, &row.expires_at))
        return invite_refuse(out, "REDEMPTION_REFUSED", "The issuer refused the pairing or returned an invalid grant.");
    sha3_256(local, 32, row.network_genesis);
    memcpy(row.peer_noise_pubkey, host, 32);
    memcpy(row.peer_master_pubkey, host, 32);
    if (!mesh_pairing_id_derive(row.network_genesis, row.peer_master_pubkey,
                               row.peer_noise_pubkey, row.pairing_id) ||
        !db_service_run_write(dbsvc, join_insert, &row))
        return invite_refuse(out, "LOCAL_SAVE_FAILED", "The issuer accepted the invite, but the local pairing could not be saved.");
    json_set_object(out);
    json_push_kv_bool(out, "ok", true);
    json_push_kv_str(out, "pairing_id", row.pairing_id);
    json_push_kv_int(out, "expires_at", row.expires_at);
    json_push_kv_int(out, "capability_mask", (int64_t)row.capability_mask);
    json_push_kv_str(out, "capability", "status_read");
    return true;
}

static void join_release(struct net_manager *nm, struct p2p_node *peer)
{
    zcl_mutex_lock(&nm->cs_nodes);
    p2p_node_release(peer);
    zcl_mutex_unlock(&nm->cs_nodes);
}

static bool join_run(struct boot_svc_ctx *svc, const struct invite_token *token,
                     const char *label, struct json_value *out)
{
    struct net_manager *nm = invite_manager(svc);
    struct node_db *ndb = boot_node_db(svc);
    if (!nm || !ndb || !ndb->open)
        return invite_refuse(out, "UNAVAILABLE", "Start a node with Noise enabled.");
    if (memcmp(nm->identity_pub, token->host, 32) == 0)
        return invite_refuse(out, "SELF_PAIRING", "Redeem the invite on the other machine.");
    bool created = false;
    struct p2p_node *peer = join_dial(nm, &token->endpoint, &created);
    if (!peer)
        return invite_refuse(out, "HOST_UNREACHABLE", "Could not reach the issuing node.");
    struct noise_transport_snapshot session;
    if (!join_session(peer, &session) || memcmp(session.remote_static, token->host, 32) != 0) {
        if (created)
            (void)p2p_node_request_disconnect(peer, P2P_DISCONNECT_APPLICATION,
                P2P_DISCONNECT_SOURCE_APPLICATION, peer->endpoint_generation);
        join_release(nm, peer);
        return invite_refuse(out, "PIN_MISMATCH", "The endpoint did not authenticate as the invited host.");
    }
    uint8_t reply[REPLY_SIZE];
    bool received = join_exchange(svc->msg_processor, peer, &session, token, label, reply);
    join_release(nm, peer);
    if (!received)
        return invite_refuse(out, "NO_REDEMPTION_REPLY", "The issuer did not confirm redemption.");
    return join_save(boot_db_service(svc), nm->identity_pub, token->host, reply, out);
}

static bool invite_join(struct boot_svc_ctx *svc, const struct json_value *params,
                        struct json_value *out)
{
    const struct json_value *in = invite_input(params);
    const char *text = in ? json_get_str(json_get(in, "token")) : NULL;
    const struct json_value *label_value = in ? json_get(in, "label") : NULL;
    const char *label = label_value ? json_get_str(label_value) : "";
    if ((label_value && label_value->type != JSON_STR) ||
        !label || !label_valid(label, strlen(label)))
        return invite_refuse(out, "INVALID_LABEL", "Use up to 64 printable ASCII characters for the label.");
    if (atomic_flag_test_and_set_explicit(&join_busy, memory_order_acquire))
        return invite_refuse(out, "JOIN_BUSY", "A pairing join is already in progress.");
    struct invite_token token = {0};
    if (token_decode(text, &token))
        join_run(svc, &token, label, out);
    else
        invite_refuse(out, "INVALID_TOKEN", "Supply a complete z23pair1 invite token.");
    memory_cleanse(token.secret, sizeof(token.secret));
    atomic_flag_clear_explicit(&join_busy, memory_order_release);
    return true;
}

bool rpc_mesh_pairing_invite(const struct json_value *params, bool help,
                             struct json_value *out)
{
    if (help) {
        json_set_str(out, "mesh_pairing_invite {endpoint: optional numeric host:port or onion:port}");
        return true;
    }
    return invite_issue(boot_active_svc(), params, out);
}

bool rpc_mesh_pairing_join(const struct json_value *params, bool help,
                           struct json_value *out)
{
    if (help) {
        json_set_str(out, "mesh_pairing_join {token: invite, label: optional device label}");
        return true;
    }
    return invite_join(boot_active_svc(), params, out);
}

#ifdef ZCL_TESTING
bool boot_mesh_invite_test_rpc(struct boot_svc_ctx *svc, bool join,
                              const struct json_value *params,
                              struct json_value *out)
{
    return join ? invite_join(svc, params, out) : invite_issue(svc, params, out);
}
#endif
