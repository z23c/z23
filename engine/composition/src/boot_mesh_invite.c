/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Issue and redeem single-use owner invites over pinned Noise. */
#include "boot_mesh_invite_private.h"

#include "boot_mesh_status_internal.h"
#include "base/cleanse.h"
#include "base/hex.h"
#include "base/serialize_le.h"
#include "config/boot_internal.h"
#include "config/boot_background_workers.h"
#include "config/db_service.h"
#include "config/mesh_vpn.h"
#include "crypto/sha3.h"
#include "json/json.h"
#include "net/connman.h"
#include "net/net.h"
#include "net/netbase.h"
#include "net/onion_stream.h"
#include "net/tor_integration.h"
#include "platform/rng.h"
#include "platform/time_compat.h"
#include "services/mesh_pairing_service.h"
#include "services/p2p_node_noise.h"
#include "sha3/shake_wrap.h"
#include "util/log_macros.h"

#include <stdatomic.h>
#include <stdio.h>
#include <string.h>

#define INVITE_PREFIX "z23pair1:"
#define INVITE_PREFIX_LEN (sizeof(INVITE_PREFIX) - 1u)
#define ENDPOINT_SIZE MESH_PAIRING_ENDPOINT_SIZE
#define TOKEN_SIZE (INVITE_PREFIX_LEN + 130u + ENDPOINT_SIZE)
#define INVITE_TTL 900
#define JOIN_NOISE_WAIT_MS INT64_C(5000)
#define JOIN_REPLY_WAIT_MS INT64_C(4000)
#define JOIN_ONION_DIAL_MS 20000
#define JOIN_DIRECT_DIAL_MS 3000
#define REDIAL_CONNECT_WAIT_MS 50
#define REDIAL_INTERVAL_MS 1000
#define REDIAL_BACKOFF_MAX_MS 60000
#define REDIAL_SLOTS 32u
#define NONCE_SIZE 32u
#define REQUEST_FIXED (NONCE_SIZE + 32u)
#define LABEL_MAX 64u
#define REPLY_OK NONCE_SIZE
#define REPLY_ID (REPLY_OK + 1u)
#define REPLY_EXPIRY (REPLY_ID + MESH_PAIRING_ID_HEX)
#define REPLY_CAP (REPLY_EXPIRY + 8u)
#define REPLY_GENERATION (REPLY_CAP + 1u)
#define REPLY_SECRET (REPLY_GENERATION + 8u)
#define REPLY_SIZE (REPLY_SECRET + 32u + SHAKE_WRAP_TAG_SIZE)

struct invite_token {
    struct net_address endpoint;
    char canonical[ENDPOINT_SIZE];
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
static _Atomic bool join_busy;

bool boot_mesh_join_in_progress(void)
{
    return atomic_load_explicit(&join_busy, memory_order_acquire);
}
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
    return mesh_pairing_endpoint_parse(text, &endpoint->svc, canonical);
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
    return fields[64] == ':' && fields[129] == ':' &&
           endpoint_parse(fields + 130, &token->endpoint, token->canonical) &&
           strcmp(fields + 130, token->canonical) == 0 && token_keys(fields, token);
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

/* One honest text per owner grant: the base status-read plus exactly the
 * opt-ins the operator chose, tunnel, compile and drop independently. */
static const char *invite_capability_text(uint64_t capability)
{
    static const char *const names[8] = {
        "status_read",
        "status_read+tunnel",
        "status_read+compile",
        "status_read+tunnel+compile",
        "status_read+private_object",
        "status_read+tunnel+private_object",
        "status_read+compile+private_object",
        "status_read+tunnel+compile+private_object",
    };
    unsigned idx = 0;
    if ((capability & MESH_PAIRING_CAP_TUNNEL) != 0)
        idx |= 1u;
    if ((capability & MESH_PAIRING_CAP_COMPILE) != 0)
        idx |= 2u;
    if ((capability & MESH_PAIRING_CAP_PRIVATE_OBJECT) != 0)
        idx |= 4u;
    return names[idx];
}

static void invite_render(struct json_value *out, const char *endpoint,
                          const uint8_t host[32], const uint8_t secret[32],
                          const uint8_t hash[32], int64_t expires,
                          uint64_t capability)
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
    json_push_kv_int(out, "capability_mask", (int64_t)capability);
    json_push_kv_str(out, "capability", invite_capability_text(capability));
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

/* Parse a comma-separated --allow list containing distinct tokens from
 * {"tunnel", "compile"}. Rejects empty strings, empty tokens, unknown tokens,
 * and duplicates. */
static bool invite_parse_allow_list(const char *text, uint64_t *bits_out)
{
    if (!text || !*text)
        return false;
    uint64_t bits = 0;
    const char *p = text;
    for (;;) {
        const char *comma = strchr(p, ',');
        size_t len = comma ? (size_t)(comma - p) : strlen(p);
        uint64_t bit = 0;
        if (len == 6 && memcmp(p, "tunnel", 6) == 0)
            bit = MESH_PAIRING_CAP_TUNNEL;
        else if (len == 7 && memcmp(p, "compile", 7) == 0)
            bit = MESH_PAIRING_CAP_COMPILE;
        else
            return false;
        if ((bits & bit) != 0)
            return false;
        bits |= bit;
        if (!comma)
            break;
        p = comma + 1;
    }
    *bits_out = bits;
    return true;
}

/* Parse the invite's optional capability opt-ins: "allow":"tunnel", "compile",
 * or "tunnel,compile" and "drop":true. The base grant is always status-read;
 * each opt-in adds its bit. Returns false after writing the refusal. */
static bool invite_capability_mask(const struct json_value *in,
                                   struct json_value *out, uint64_t *mask_out)
{
    const struct json_value *allow = in ? json_get(in, "allow") : NULL;
    uint64_t allow_bits = 0;
    if (allow && !invite_parse_allow_list(json_get_str(allow), &allow_bits)) {
        (void)invite_refuse(out, "CAPABILITY_UNAVAILABLE",
                            "Available allow opt-ins are tunnel and compile "
                            "(comma-separated, without duplicates).");
        return false;
    }
    const struct json_value *drop_value = in ? json_get(in, "drop") : NULL;
    if (drop_value && drop_value->type != JSON_BOOL) {
        (void)invite_refuse(out, "INVALID_DROP", "drop must be a boolean.");
        return false;
    }
    uint64_t mask = MESH_PAIRING_CAP_STATUS_READ | allow_bits;
    if (drop_value && json_get_bool(drop_value))
        mask |= MESH_PAIRING_CAP_PRIVATE_OBJECT;
    *mask_out = mask;
    return true;
}

static bool invite_issue(struct boot_svc_ctx *svc, const struct json_value *params,
                         struct json_value *out)
{
    struct net_manager *nm = invite_manager(svc);
    struct node_db *ndb = boot_node_db(svc);
    if (!nm || !ndb || !ndb->open)
        return invite_refuse(out, "UNAVAILABLE",
                             "Start a node with -noisetransport=1 (or -meshvpn=1).");
    const struct json_value *in = invite_input(params);
    char endpoint[ENDPOINT_SIZE];
    if (!issuer_endpoint(in ? json_get(in, "endpoint") : NULL, endpoint))
        return invite_refuse(out, "ENDPOINT_REQUIRED",
                             "Supply a reachable numeric or onion endpoint with a port.");
    uint64_t mask = 0;
    if (!invite_capability_mask(in, out, &mask))
        return true;
    int64_t now = (int64_t)platform_time_wall_time_t();
    uint8_t secret[32], hash[32];
    bool issued = mesh_pairing_owner_invite_create(ndb, nm->identity_pub,
        mask, INVITE_TTL, now, secret, hash);
    if (issued)
        invite_render(out, endpoint, nm->identity_pub, secret, hash,
                      now + INVITE_TTL, mask);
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

static bool bmi_reply_encode(uint8_t reply[REPLY_SIZE], const uint8_t invite_secret[32],
                         const struct db_mesh_pairing *row,
                         const struct mesh_pairing_relay_credential *credential)
{
    reply[REPLY_OK] = 1;
    memcpy(reply + REPLY_ID, row->pairing_id, MESH_PAIRING_ID_HEX);
    zcl_write_u64_le(reply + REPLY_EXPIRY, (uint64_t)row->expires_at);
    reply[REPLY_CAP] = (uint8_t)row->capability_mask;
    zcl_write_u64_le(reply + REPLY_GENERATION, credential->generation);
    /* Only the one-use invite may wrap this reply. Its request nonce is in
     * the AD, and pinned Noise also authenticates the transport endpoints.
     * The shared relay credential stays out of generic P2P message buffers. */
    struct shake_wrap_state wrap = {0};
    bool ok = shake_wrap_init(&wrap, invite_secret) &&
        shake_wrap_seal(&wrap, reply, REPLY_SECRET, credential->secret,
                        sizeof(credential->secret), reply + REPLY_SECRET,
                        REPLY_SIZE - REPLY_SECRET);
    shake_wrap_destroy(&wrap);
    return ok;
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
    uint8_t reply[REPLY_SIZE] = {0};
    memcpy(reply, wire, NONCE_SIZE);
    const uint8_t *local = mp->net_mgr->identity_pub;
    struct db_mesh_pairing row;
    struct mesh_pairing_relay_credential credential;
    int64_t now = (int64_t)platform_time_wall_time_t();
    if (memcmp(local, session->remote_static, 32) != 0 &&
        mesh_pairing_owner_invite_redeem(ndb, wire + NONCE_SIZE, local,
                                         session->remote_static, now, &row, &credential))
        if (!bmi_reply_encode(reply, wire + NONCE_SIZE, &row, &credential))
            reply[REPLY_OK] = 0;
    (void)mesh_status_send(mp, peer, MESH_INVITE_REPLY, reply, sizeof(reply));
    memory_cleanse(&credential, sizeof(credential));
    memory_cleanse(reply, sizeof(reply));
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

static atomic_bool redial_stop;
static _Atomic uint64_t redial_generation;

static bool join_dial_cancelled(void *ctx)
{
    const uint64_t *generation = ctx;
    return generation && (atomic_load_explicit(&redial_stop, memory_order_acquire) ||
           *generation != atomic_load_explicit(&redial_generation, memory_order_acquire));
}

/* Compose the shared nonblocking connector with the redial generation fence. */
static bool redial_connect_direct(const struct net_service *target,
                                  zcl_socket_t *sock, uint64_t *generation)
{
    enum zcl_connect_start started = connect_socket_start(target, sock);
    if (started != ZCL_CONNECT_START_IN_PROGRESS)
        return started == ZCL_CONNECT_START_CONNECTED;
    const int64_t deadline = platform_time_monotonic_ms() + JOIN_DIRECT_DIAL_MS;
    platform_socket_pollfd wait = {.fd = *sock, .events = PLATFORM_SOCKET_POLL_WRITE};
    while (!join_dial_cancelled(generation)) {
        int64_t remaining = deadline - platform_time_monotonic_ms();
        if (remaining <= 0)
            break;
        int timeout = remaining < REDIAL_CONNECT_WAIT_MS ? (int)remaining : REDIAL_CONNECT_WAIT_MS;
        int ready = platform_socket_poll(&wait, 1, timeout);
        if (ready == 0)
            continue;
        if (ready > 0 && connect_socket_check(*sock))
            return true;
        break;
    }
    close_socket(sock);
    return false;
}

static struct p2p_node *join_dial(struct net_manager *nm,
                                  const struct net_address *target,
                                  int onion_timeout_ms, uint64_t *generation, bool *created)
{
    struct net_address endpoint = *target;
    if (join_dial_cancelled(generation) || !netbase_clearnet_dial_allowed(&endpoint.svc))
        return NULL;
    zcl_socket_t sock = ZCL_INVALID_SOCKET;
    bool connected = net_addr_is_tor(&endpoint.svc.addr)
        ? onion_stream_connect_cancelable(&endpoint.svc, &sock, onion_timeout_ms,
                                          join_dial_cancelled, generation)
        : generation ? redial_connect_direct(&endpoint.svc, &sock, generation)
                     : connect_socket_directly(&endpoint.svc, &sock, JOIN_DIRECT_DIAL_MS);
    if (!connected)
        return NULL;
    if (join_dial_cancelled(generation)) {
        close_socket(&sock);
        return NULL;
    }
    endpoint.nServices |= NODE_NOISE_HYBRID;
    return connect_node_from_socket(nm, &endpoint, NULL, sock, created);
}

static bool join_session(struct p2p_node *peer,
                         struct noise_transport_snapshot *session,
                         uint64_t *generation)
{
    int64_t deadline = platform_time_monotonic_ms() + JOIN_NOISE_WAIT_MS;
    while (!peer->disconnect && platform_time_monotonic_ms() < deadline) {
        if (join_dial_cancelled(generation))
            return false;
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
    memory_cleanse(&exchange, sizeof(exchange));
    exchange_leave();
    return received;
}

static bool join_reply_expiry(const uint8_t reply[REPLY_SIZE],
                              int64_t now, int64_t *expires)
{
    char pairing_id[65] = {0};
    memcpy(pairing_id, reply + REPLY_ID, MESH_PAIRING_ID_HEX);
    if (reply[REPLY_OK] != 1 || !mesh_pairing_owner_mask_valid(reply[REPLY_CAP]) ||
        strspn(pairing_id, "0123456789abcdef") != MESH_PAIRING_ID_HEX)
        return false;
    uint64_t expiry = zcl_read_u64_le(reply + REPLY_EXPIRY);
    if (now <= 0 || expiry <= (uint64_t)now || expiry > INT64_MAX ||
        expiry - (uint64_t)now > MESH_PAIRING_MAX_LIFETIME_SECONDS + 300u)
        return false;
    *expires = (int64_t)expiry;
    return true;
}

struct join_pairing {
    struct db_mesh_pairing *row;
    const struct mesh_pairing_relay_credential *credential;
};

static bool join_insert(struct node_db *ndb, void *ctx)
{
    struct join_pairing *join = ctx;
    return db_mesh_pairing_relay_install(ndb, join->row, join->credential);
}

static bool join_save(struct db_service *dbsvc, const uint8_t local[32],
                      const struct invite_token *token, const uint8_t reply[REPLY_SIZE],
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
    memcpy(row.peer_endpoint, token->canonical, sizeof(row.peer_endpoint));
    sha3_256(local, 32, row.network_genesis);
    memcpy(row.peer_noise_pubkey, token->host, 32);
    memcpy(row.peer_master_pubkey, token->host, 32);
    struct mesh_pairing_relay_credential credential = {
        .generation = zcl_read_u64_le(reply + REPLY_GENERATION),
    };
    memcpy(credential.pairing_id, reply + REPLY_ID, MESH_PAIRING_ID_HEX);
    struct shake_wrap_state wrap = {0};
    bool unwrapped = shake_wrap_init(&wrap, token->secret) &&
        shake_wrap_open(&wrap, reply, REPLY_SECRET, reply + REPLY_SECRET,
                        REPLY_SIZE - REPLY_SECRET, credential.secret, sizeof(credential.secret));
    shake_wrap_destroy(&wrap);
    struct join_pairing join = {&row, &credential};
    bool saved = unwrapped && mesh_pairing_id_derive(row.network_genesis, row.peer_master_pubkey,
                                       row.peer_noise_pubkey, row.pairing_id) &&
                 db_service_run_write(dbsvc, join_insert, &join);
    memory_cleanse(&credential, sizeof(credential));
    if (!saved)
        return invite_refuse(out, "LOCAL_SAVE_FAILED", "The issuer accepted the invite, but the local pairing could not be saved.");
    json_set_object(out);
    json_push_kv_bool(out, "ok", true);
    json_push_kv_str(out, "pairing_id", row.pairing_id);
    json_push_kv_int(out, "expires_at", row.expires_at);
    json_push_kv_int(out, "capability_mask", (int64_t)row.capability_mask);
    json_push_kv_str(out, "capability",
                     invite_capability_text(row.capability_mask));
    json_push_kv_str(out, "peer_endpoint", row.peer_endpoint);
    json_push_kv_int(out, "remote_capability_mask", reply[REPLY_CAP]);
    return true;
}

static void join_release(struct net_manager *nm, struct p2p_node *peer)
{
    zcl_mutex_lock(&nm->cs_nodes);
    p2p_node_release(peer);
    zcl_mutex_unlock(&nm->cs_nodes);
}

struct redial_slot {
    char id[MESH_PAIRING_ID_HEX + 1];
    int64_t retry_at;
    int delay_ms;
};

static struct redial_slot redial_slots[REDIAL_SLOTS];
static pthread_mutex_t redial_wake_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t redial_wake_cond = PTHREAD_COND_INITIALIZER;
static atomic_bool redial_running;
static atomic_int_fast64_t redial_attempts;
static atomic_int_fast64_t redial_connected;
static atomic_int_fast64_t redial_failures;

struct boot_mesh_redial_status boot_mesh_redial_snapshot(void)
{
    return (struct boot_mesh_redial_status){
        .running = atomic_load(&redial_running),
        .attempts = atomic_load(&redial_attempts),
        .connected = atomic_load(&redial_connected),
        .failures = atomic_load(&redial_failures),
    };
}
static pthread_t redial_thread;
static bool redial_started;

static struct redial_slot *redial_slot_for(const char *id)
{
    struct redial_slot *earliest = &redial_slots[0];
    for (size_t i = 0; i < REDIAL_SLOTS; i++) {
        struct redial_slot *slot = &redial_slots[i];
        if (strcmp(slot->id, id) == 0)
            return slot;
        if (slot->retry_at < earliest->retry_at)
            earliest = slot;
    }
    *earliest = (struct redial_slot){0};
    memcpy(earliest->id, id, sizeof(earliest->id));
    return earliest;
}

static bool redial_have_capacity(struct net_manager *nm)
{
    zcl_mutex_lock(&nm->cs_nodes);
    bool capacity = nm->max_connections > 0 &&
                    nm->num_nodes < (size_t)nm->max_connections;
    zcl_mutex_unlock(&nm->cs_nodes);
    return capacity;
}

void boot_mesh_redial_wake(void)
{
    pthread_mutex_lock(&redial_wake_lock);
    atomic_fetch_add_explicit(&redial_generation, 1, memory_order_release);
    pthread_cond_signal(&redial_wake_cond);
    pthread_mutex_unlock(&redial_wake_lock);
}

static void redial_wait(uint64_t generation)
{
    struct timespec deadline;
    (void)platform_time_realtime_timespec(&deadline);
    deadline.tv_sec += REDIAL_INTERVAL_MS / 1000;
    pthread_mutex_lock(&redial_wake_lock);
    if (!join_dial_cancelled(&generation))
        (void)pthread_cond_timedwait(&redial_wake_cond, &redial_wake_lock, &deadline);
    pthread_mutex_unlock(&redial_wake_lock);
}

static const char *redial_connect(struct net_manager *nm, struct node_db *ndb,
                                  const struct db_mesh_pairing *row, uint64_t generation)
{
    struct net_address target = {0};
    char canonical[ENDPOINT_SIZE];
    if (!endpoint_parse(row->peer_endpoint, &target, canonical))
        return "invalid_endpoint";
    bool created = false;
    struct p2p_node *peer = join_dial(nm, &target, ONION_STREAM_CONNECT_TIMEOUT_MS,
                                      &generation, &created);
    if (!peer)
        return "unreachable";
    struct noise_transport_snapshot session;
    bool pinned = join_session(peer, &session, &generation) &&
                  memcmp(session.remote_static, row->peer_noise_pubkey, 32) == 0;
    struct db_mesh_pairing current;
    bool active = pinned && db_mesh_pairing_find(ndb, row->pairing_id, &current) &&
        mesh_pairing_allows(&current, MESH_PAIRING_CAP_STATUS_READ,
                            (int64_t)platform_time_wall_time_t());
    if (created && !active)
        (void)p2p_node_request_disconnect(peer, P2P_DISCONNECT_APPLICATION,
            P2P_DISCONNECT_SOURCE_APPLICATION, peer->endpoint_generation);
    join_release(nm, peer);
    if (!pinned)
        return "noise_not_authenticated";
    return active ? NULL : "pairing_inactive";
}

static void redial_disconnect_stale(struct net_manager *nm, struct p2p_node *peer)
{
    if (p2p_node_request_disconnect(peer, P2P_DISCONNECT_APPLICATION,
            P2P_DISCONNECT_SOURCE_APPLICATION, peer->endpoint_generation))
        connman_wake_socket_handler(nm->owner);
}

static void redial_pairing(struct net_manager *nm, struct node_db *ndb,
                           const struct db_mesh_pairing *row, uint64_t generation,
                           bool refreshing)
{
    if (join_dial_cancelled(&generation))
        return;
    struct redial_slot *slot = redial_slot_for(row->pairing_id);
    if (slot->retry_at > platform_time_monotonic_ms())
        return;
    struct noise_transport_snapshot session;
    struct p2p_node *live = boot_mesh_find_session_peer(nm, row->peer_noise_pubkey, &session);
    if (live) {
        if (refreshing)
            redial_disconnect_stale(nm, live);
        join_release(nm, live);
        slot->delay_ms = 0;
        if (!refreshing)
            return;
    }
    if (!redial_have_capacity(nm))
        return;
    atomic_fetch_add(&redial_attempts, 1);
    const char *failure = redial_connect(nm, ndb, row, generation);
    if (join_dial_cancelled(&generation))
        return;
    if (!failure) {
        slot->delay_ms = 0;
        slot->retry_at = 0;
        atomic_fetch_add(&redial_connected, 1);
        LOG_INFO("net.mesh_redial", "pairing=%s state=connected", row->pairing_id);
        return;
    }
    atomic_fetch_add(&redial_failures, 1);
    int next = slot->delay_ms ? slot->delay_ms * 2 : 2000;
    slot->delay_ms = next < REDIAL_BACKOFF_MAX_MS ? next : REDIAL_BACKOFF_MAX_MS;
    slot->retry_at = platform_time_monotonic_ms() + slot->delay_ms;
    LOG_INFO("net.mesh_redial", "pairing=%s state=%s retry_ms=%d",
             row->pairing_id, failure, slot->delay_ms);
}

static void *redial_main(void *arg)
{
    struct boot_svc_ctx *svc = arg;
    char cursor[MESH_PAIRING_ID_HEX + 1] = {0};
    uint64_t seen_generation = 0;
    bool refreshing = false;
    atomic_store(&redial_running, true);
    while (!atomic_load_explicit(&redial_stop, memory_order_acquire)) {
        uint64_t generation = atomic_load_explicit(&redial_generation, memory_order_acquire);
        if (generation != seen_generation) {
            seen_generation = generation;
            memset(redial_slots, 0, sizeof(redial_slots));
            cursor[0] = '\0';
            refreshing = true;
        }
        struct net_manager *nm = boot_running(svc) ? invite_manager(svc) : NULL;
        struct node_db *ndb = nm ? boot_node_db(svc) : NULL;
        struct db_mesh_pairing row;
        int64_t now = (int64_t)platform_time_wall_time_t();
        if (db_mesh_pairing_next_endpoint(ndb, cursor, now, &row)) {
            memcpy(cursor, row.pairing_id, sizeof(cursor));
            redial_pairing(nm, ndb, &row, generation, refreshing);
        } else {
            cursor[0] = '\0';
            refreshing = false;
        }
        if (!refreshing)
            redial_wait(generation);
    }
    atomic_store(&redial_running, false);
    return NULL;
}

void boot_mesh_redial_start(struct boot_svc_ctx *svc)
{
    if (redial_started || !invite_manager(svc))
        return;
    memset(redial_slots, 0, sizeof(redial_slots));
    atomic_store(&redial_attempts, 0);
    atomic_store(&redial_connected, 0);
    atomic_store(&redial_failures, 0);
    atomic_store_explicit(&redial_generation, 0, memory_order_release);
    atomic_store_explicit(&redial_stop, false, memory_order_release);
    if (!boot_start_thread_service(&redial_thread, &redial_started, redial_main, svc))
        LOG_ERROR("net.mesh_redial", "Could not start pairing redial worker");
}

void boot_mesh_redial_shutdown(void)
{
    if (!redial_started)
        return;
    atomic_store_explicit(&redial_stop, true, memory_order_release);
    boot_mesh_redial_wake();
    (void)boot_join_thread_bounded(redial_thread, "mesh redial", 8);
    redial_started = false;
}

static bool join_run(struct boot_svc_ctx *svc, const struct invite_token *token,
                     const char *label, struct json_value *out)
{
    struct net_manager *nm = invite_manager(svc);
    struct node_db *ndb = boot_node_db(svc);
    if (!nm || !ndb || !ndb->open)
        return invite_refuse(out, "UNAVAILABLE",
                             "Start a node with -noisetransport=1 (or -meshvpn=1).");
    if (memcmp(nm->identity_pub, token->host, 32) == 0)
        return invite_refuse(out, "SELF_PAIRING", "Redeem the invite on the other machine.");
    bool created = false;
    struct p2p_node *peer = join_dial(nm, &token->endpoint, JOIN_ONION_DIAL_MS, NULL, &created);
    if (!peer)
        return invite_refuse(out, "HOST_UNREACHABLE", "Could not reach the issuing node.");
    struct noise_transport_snapshot session;
    if (!join_session(peer, &session, NULL) || memcmp(session.remote_static, token->host, 32) != 0) {
        if (created)
            (void)p2p_node_request_disconnect(peer, P2P_DISCONNECT_APPLICATION,
                P2P_DISCONNECT_SOURCE_APPLICATION, peer->endpoint_generation);
        join_release(nm, peer);
        return invite_refuse(out, "PIN_MISMATCH", "The endpoint did not authenticate as the invited host.");
    }
    uint8_t reply[REPLY_SIZE];
    bool received = join_exchange(svc->msg_processor, peer, &session, token, label, reply);
    join_release(nm, peer);
    bool saved = received
        ? join_save(boot_db_service(svc), nm->identity_pub, token, reply, out)
        : invite_refuse(out, "NO_REDEMPTION_REPLY", "The issuer did not confirm redemption.");
    memory_cleanse(reply, sizeof(reply));
    return saved;
}

static void join_apply_alias(struct json_value *out, const char *name)
{
    if (!name || !name[0] || !out || !json_get_bool(json_get(out, "ok")))
        return;
    const char *pid = json_get_str(json_get(out, "pairing_id"));
    if (!pid || !pid[0])
        return;
    char pid_hex[65], alias[MESH_OVERLAY_ALIAS_MAX], refusal[32];
    if (mesh_vpn_set_alias(pid, name, pid_hex, alias, refusal))
        json_push_kv_str(out, "alias", alias);
    else
        json_push_kv_str(out, "alias_warning",
                         refusal[0] ? refusal : "refused");
}

static bool join_opt_str(const struct json_value *in, const char *key,
                         const char **out)
{
    const struct json_value *v = in ? json_get(in, key) : NULL;
    if (!v) {
        *out = "";
        return true;
    }
    const char *s = v->type == JSON_STR ? json_get_str(v) : NULL;
    if (!s)
        return false;
    *out = s;
    return true;
}

static bool invite_join(struct boot_svc_ctx *svc, const struct json_value *params,
                        struct json_value *out)
{
    const struct json_value *in = invite_input(params);
    const char *text = in ? json_get_str(json_get(in, "token")) : NULL;
    const char *label = "";
    if (!join_opt_str(in, "label", &label) || !label_valid(label, strlen(label)))
        return invite_refuse(out, "INVALID_LABEL", "Use up to 64 printable ASCII characters for the label.");
    const char *name = "";
    if (!join_opt_str(in, "name", &name))
        return invite_refuse(out, "INVALID_NAME", "name must be a string MagicDNS label.");
    if (atomic_exchange_explicit(&join_busy, true, memory_order_acquire))
        return invite_refuse(out, "JOIN_BUSY", "A pairing join is already in progress.");
    struct invite_token token = {0};
    if (token_decode(text, &token)) {
        if (join_run(svc, &token, label, out))
            join_apply_alias(out, name);
    } else {
        invite_refuse(out, "INVALID_TOKEN", "Supply a complete z23pair1 invite token.");
    }
    memory_cleanse(token.secret, sizeof(token.secret));
    atomic_store_explicit(&join_busy, false, memory_order_release);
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
        json_set_str(out, "mesh_pairing_join {token: invite, label: optional device label, name: optional MagicDNS alias}");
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
