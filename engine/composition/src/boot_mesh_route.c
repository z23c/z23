/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * SPDX-License-Identifier: Apache-2.0
 * Purpose: Bounded direct route acquisition and established mesh session selection. */

#include "config/boot_mesh_route.h"
#include "boot_mesh_invite_private.h"
#include "boot_mesh_status_internal.h"

#include "adapters/outbound/network/network_change.h"
#include "base/safe_alloc.h"
#include "config/boot_internal.h"
#include "config/boot_zcode_dht_reachability.h"
#include "config/db_service.h"
#include "config/mesh_ping.h"
#include "config/mesh_relay.h"
#include "gamelink/directlink_route.h"
#include "models/mesh_pairing.h"
#include "net/connman.h"
#include "net/net.h"
#include "net/netbase.h"
#include "net/noise_transport.h"
#include "platform/time_compat.h"
#include "services/p2p_node_noise.h"
#include "services/subordinate_work_admission.h"
#include "util/log_macros.h"
#include "util/sync.h"

#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>

#define ROUTE_BACKOFF_BASE_MS UINT64_C(1000)

/* The relay picker calls the shared session selector synchronously. Status
 * can use that picker without its probes advancing production route state. */
static _Thread_local bool g_inspect_relay_candidate;

bool boot_mesh_relay_candidate_status(const uint8_t peer_noise[32])
{
    if (netbase_onlynet_onion())
        return false;
    bool prior = g_inspect_relay_candidate;
    g_inspect_relay_candidate = true;
    bool available = mesh_relay_has_relay_peer(peer_noise);
    g_inspect_relay_candidate = prior;
    return available && !netbase_onlynet_onion();
}

struct mesh_route_slot {
    bool used;
    bool terminal;
    enum boot_mesh_route_result terminal_result;
    char pairing_id[65];
    struct net_address endpoint;
    uint64_t deadline_ms;
    uint64_t next_attempt_ms;
    uint8_t attempts;
};

static zcl_mutex_t g_route_lock;
static _Atomic int g_route_lock_state;
static struct mesh_route_slot g_routes[BOOT_MESH_ROUTE_MAX];

#define MESH_SESSION_ROUTE_MAX 64u

struct mesh_session_identity {
    uint64_t serial;
    uint64_t generation;
};

struct mesh_session_route {
    struct directlink_route_tracker tracker;
    struct mesh_session_identity direct;
    struct mesh_session_identity onion;
    uint64_t capture_order;
};
static struct mesh_session_route g_session_routes[MESH_SESSION_ROUTE_MAX];
static _Atomic uint64_t g_session_capture_order;
static uint64_t g_session_reset_order;

struct mesh_network_watch {
    struct network_change_port port;
    struct mesh_network_watch *next;
};
static struct mesh_network_watch *g_network_change;
static struct mesh_network_watch *g_network_retired;

static void route_lock(void)
{
    if (atomic_load_explicit(&g_route_lock_state, memory_order_acquire) != 2) {
        int expected = 0;
        if (atomic_compare_exchange_strong_explicit(
                &g_route_lock_state, &expected, 1, memory_order_acq_rel,
                memory_order_acquire)) {
            zcl_mutex_init(&g_route_lock);
            atomic_store_explicit(&g_route_lock_state, 2,
                                  memory_order_release);
        } else {
            while (atomic_load_explicit(&g_route_lock_state,
                                        memory_order_acquire) != 2)
                ;
        }
    }
    zcl_mutex_lock(&g_route_lock);
}

static uint64_t route_deadline(uint64_t now, uint64_t delay)
{
    return delay > UINT64_MAX - now ? UINT64_MAX : now + delay;
}

static void route_expire_slot(struct mesh_route_slot *slot, uint64_t now_ms)
{
    if (!slot->used || now_ms < slot->deadline_ms)
        return;
    const uint64_t retention_end =
        route_deadline(slot->deadline_ms, BOOT_MESH_ROUTE_TERMINAL_RETENTION_MS);
    if (slot->terminal || now_ms >= retention_end) {
        memset(slot, 0, sizeof(*slot));
        return;
    }
    slot->terminal = true;
    slot->terminal_result = BOOT_MESH_ROUTE_EXHAUSTED;
    slot->deadline_ms = retention_end;
}

static struct mesh_route_slot *route_slot(const char *pairing_id,
                                          const struct net_address *endpoint,
                                          uint64_t now_ms)
{
    struct mesh_route_slot *free_slot = NULL;
    struct mesh_route_slot *oldest = NULL;
    for (size_t i = 0; i < BOOT_MESH_ROUTE_MAX; i++) {
        struct mesh_route_slot *slot = &g_routes[i];
        route_expire_slot(slot, now_ms);
        if (slot->used && strcmp(slot->pairing_id, pairing_id) == 0) {
            if (!net_service_eq(&slot->endpoint.svc, &endpoint->svc)) {
                free_slot = slot;
                break;
            }
            return slot;
        }
        if (slot->terminal && slot->terminal_result == BOOT_MESH_ROUTE_EXHAUSTED &&
            (!oldest || slot->deadline_ms < oldest->deadline_ms))
            oldest = slot;
        if (!slot->used && !free_slot)
            free_slot = slot;
    }
    if (!free_slot)
        free_slot = oldest;
    if (!free_slot)
        return NULL;
    memset(free_slot, 0, sizeof(*free_slot));
    free_slot->used = true;
    memcpy(free_slot->pairing_id, pairing_id, 65);
    free_slot->endpoint = *endpoint;
    free_slot->deadline_ms = route_deadline(now_ms, BOOT_MESH_ROUTE_LIFETIME_MS);
    return free_slot;
}

static enum boot_mesh_route_result route_queue_attempt(
    struct mesh_route_slot *slot, bool resource_admitted, uint64_t now_ms,
    struct connman *connman)
{
    if (slot->attempts >= BOOT_MESH_ROUTE_MAX_ATTEMPTS)
        return BOOT_MESH_ROUTE_PENDING;
    if (now_ms < slot->next_attempt_ms)
        return BOOT_MESH_ROUTE_PENDING;
    if (!resource_admitted)
        return BOOT_MESH_ROUTE_RESOURCE_DEFERRED;

    struct net_address endpoint = slot->endpoint;
    endpoint.nServices |= NODE_NOISE_HYBRID;
    if (!connman_queue_dht_hint(connman, &endpoint))
        return BOOT_MESH_ROUTE_RESOURCE_DEFERRED;
    slot->attempts++;
    uint64_t delay = ROUTE_BACKOFF_BASE_MS << (slot->attempts - 1u);
    slot->next_attempt_ms = route_deadline(now_ms, delay);
    return BOOT_MESH_ROUTE_PENDING;
}

static enum boot_mesh_route_result route_step_locked(
    struct mesh_route_slot *slot, enum boot_mesh_route_observation observation,
    bool resource_admitted, uint64_t now_ms, struct connman *connman)
{
    if (!slot || !connman || netbase_onlynet_onion())
        return BOOT_MESH_ROUTE_UNAVAILABLE;
    if (slot->terminal && slot->terminal_result != BOOT_MESH_ROUTE_EXHAUSTED)
        return slot->terminal_result;
    if (observation == BOOT_MESH_ROUTE_OBS_MATCHED_NOISE) {
        memset(slot, 0, sizeof(*slot));
        return BOOT_MESH_ROUTE_ACQUIRED;
    }
    if (observation == BOOT_MESH_ROUTE_OBS_WRONG_NOISE ||
        observation == BOOT_MESH_ROUTE_OBS_PLAINTEXT) {
        slot->terminal = true;
        slot->terminal_result =
            observation == BOOT_MESH_ROUTE_OBS_WRONG_NOISE
                ? BOOT_MESH_ROUTE_IDENTITY_MISMATCH
                : BOOT_MESH_ROUTE_DOWNGRADE;
        slot->deadline_ms = route_deadline(now_ms, BOOT_MESH_ROUTE_TERMINAL_RETENTION_MS);
        return slot->terminal_result;
    }
    if (slot->terminal)
        return slot->terminal_result;
    if (now_ms >= slot->deadline_ms) {
        route_expire_slot(slot, now_ms);
        return slot->terminal_result;
    }
    if (observation == BOOT_MESH_ROUTE_OBS_CONNECTING)
        return BOOT_MESH_ROUTE_PENDING;
    return route_queue_attempt(slot, resource_admitted, now_ms, connman);
}

static size_t route_collect_candidate_peers(
    struct net_manager *manager, const struct net_address *endpoint,
    struct p2p_node *peers[CONNMAN_DHT_HINT_MAX])
{
    size_t count = 0;
    zcl_mutex_lock(&manager->cs_nodes);
    for (size_t i = 0; i < manager->num_nodes && count < CONNMAN_DHT_HINT_MAX;
         i++) {
        struct p2p_node *peer = manager->nodes[i];
        if (!peer || peer->inbound || peer->disconnect ||
            !net_service_eq(&peer->addr.svc, &endpoint->svc))
            continue;
        peers[count++] = peer;
        p2p_node_add_ref(peer);
    }
    zcl_mutex_unlock(&manager->cs_nodes);
    return count;
}

static enum boot_mesh_route_observation route_classify_peer_snapshots(
    struct p2p_node *peers[CONNMAN_DHT_HINT_MAX], size_t count,
    const uint8_t expected_static[32], struct p2p_node **matched_out,
    struct noise_transport_snapshot *session_out)
{
    enum boot_mesh_route_observation observed = BOOT_MESH_ROUTE_OBS_NONE;
    struct p2p_node *matched = NULL;
    for (size_t i = 0; i < count; i++) {
        struct p2p_node *peer = peers[i];
        struct noise_transport_snapshot snapshot;
        memset(&snapshot, 0, sizeof(snapshot));
        if (p2p_node_noise_snapshot(peer, &snapshot) &&
            snapshot.established) {
            if (memcmp(snapshot.remote_static, expected_static, 32) == 0) {
                if (!matched) {
                    matched = peer;
                    *session_out = snapshot;
                }
                if (observed != BOOT_MESH_ROUTE_OBS_WRONG_NOISE &&
                    observed != BOOT_MESH_ROUTE_OBS_PLAINTEXT)
                    observed = BOOT_MESH_ROUTE_OBS_MATCHED_NOISE;
                continue;
            }
            observed = BOOT_MESH_ROUTE_OBS_WRONG_NOISE;
            (void)p2p_node_request_disconnect(
                peer, P2P_DISCONNECT_APPLICATION,
                P2P_DISCONNECT_SOURCE_APPLICATION,
                peer->endpoint_generation);
        } else if (atomic_load_explicit(&peer->state, memory_order_acquire) >=
                       PEER_HANDSHAKE_COMPLETE) {
            if (observed != BOOT_MESH_ROUTE_OBS_WRONG_NOISE)
                observed = BOOT_MESH_ROUTE_OBS_PLAINTEXT;
            (void)p2p_node_request_disconnect(
                peer, P2P_DISCONNECT_APPLICATION,
                P2P_DISCONNECT_SOURCE_APPLICATION, peer->endpoint_generation);
        } else if (observed == BOOT_MESH_ROUTE_OBS_NONE) {
            observed = BOOT_MESH_ROUTE_OBS_CONNECTING;
        }
    }
    *matched_out = matched;
    return observed;
}

static enum boot_mesh_route_observation route_observe_peer(
    struct net_manager *manager, const struct net_address *endpoint,
    const uint8_t expected_static[32], struct p2p_node **matched_out,
    struct noise_transport_snapshot *session_out)
{
    struct p2p_node *peers[CONNMAN_DHT_HINT_MAX];
    size_t count = route_collect_candidate_peers(manager, endpoint, peers);
    struct p2p_node *matched = NULL;
    enum boot_mesh_route_observation observed = route_classify_peer_snapshots(
        peers, count, expected_static, &matched, session_out);
    for (size_t i = 0; i < count; i++)
        if (peers[i] != matched)
            p2p_node_release(peers[i]);
    *matched_out = matched;
    return observed;
}

static bool route_resources_admit(struct boot_svc_ctx *svc)
{
    struct node_db *ndb = boot_node_db(svc);
    struct db_service *dbsvc = boot_db_service(svc);
    if (!ndb || !dbsvc)
        return false;
    struct subordinate_work_facts facts;
    struct zcl_result observed = subordinate_work_admission_observe(
        boot_running(svc), db_service_is_started(dbsvc), ndb, &facts);
    return observed.ok && subordinate_work_admission_decide(&facts) ==
                              SUBORDINATE_WORK_ADMIT;
}

static bool route_acquire_args_valid(
    struct boot_svc_ctx *svc, const struct db_mesh_pairing *pairing,
    struct p2p_node **peer_out, struct noise_transport_snapshot *session_out,
    uint64_t wall_unix, uint64_t monotonic_ms)
{
    if (!svc || !svc->connman || !svc->msg_processor ||
        !svc->msg_processor->net_mgr || !pairing || !peer_out || !session_out ||
        wall_unix == 0 || monotonic_ms == 0)
        return false;
    return true;
}

#ifdef ZCL_TESTING
static _Thread_local const uint8_t *route_test_master;
static _Thread_local const struct net_address *route_test_endpoint;
static _Thread_local bool route_test_ambiguous;

void boot_mesh_route_test_lookup(const uint8_t master[32],
                                 const struct net_address *endpoint, bool ambiguous)
{
    route_test_master = master;
    route_test_endpoint = endpoint;
    route_test_ambiguous = ambiguous;
}
#endif

static enum boot_mesh_route_result route_endpoint_lookup(
    const struct db_mesh_pairing *pairing, uint64_t wall, uint64_t ms,
    struct net_address *endpoint)
{
#ifdef ZCL_TESTING
    if (route_test_master) {
        if (memcmp(route_test_master, pairing->peer_master_pubkey, 32) ||
            route_test_ambiguous)
            return BOOT_MESH_ROUTE_AMBIGUOUS_ENDPOINT;
        if (!route_test_endpoint) return BOOT_MESH_ROUTE_NO_ENDPOINT;
        *endpoint = *route_test_endpoint;
        return BOOT_MESH_ROUTE_ACQUIRED;
    }
#endif
    struct vcs_zcode_dht_time now = {.wall_unix = wall, .monotonic_s = ms / 1000u};
    if (!boot_zcode_dht_reachability_refresh(pairing->network_genesis, now))
        return BOOT_MESH_ROUTE_UNAVAILABLE;
    switch (boot_zcode_dht_reachability_direct_for_master(pairing->peer_master_pubkey,
                                                           endpoint)) {
    case BOOT_ZCODE_DHT_DIRECT_FOUND: return BOOT_MESH_ROUTE_ACQUIRED;
    case BOOT_ZCODE_DHT_DIRECT_MISSING: return BOOT_MESH_ROUTE_NO_ENDPOINT;
    case BOOT_ZCODE_DHT_DIRECT_AMBIGUOUS: return BOOT_MESH_ROUTE_AMBIGUOUS_ENDPOINT;
    default: return BOOT_MESH_ROUTE_UNAVAILABLE;
    }
}

enum boot_mesh_route_result boot_mesh_route_acquire(
    struct boot_svc_ctx *svc, const struct db_mesh_pairing *pairing,
    uint64_t wall_unix, uint64_t monotonic_ms, struct p2p_node **peer_out,
    struct noise_transport_snapshot *session_out)
{
    if (peer_out)
        *peer_out = NULL;
    if (netbase_onlynet_onion() || !route_acquire_args_valid(svc, pairing, peer_out, session_out,
                                  wall_unix, monotonic_ms))
        return BOOT_MESH_ROUTE_UNAVAILABLE;

    struct net_address endpoint;
    enum boot_mesh_route_result lookup = route_endpoint_lookup(
        pairing, wall_unix, monotonic_ms, &endpoint);
    if (lookup != BOOT_MESH_ROUTE_ACQUIRED)
        return lookup;

    struct p2p_node *matched = NULL;
    enum boot_mesh_route_observation observation = route_observe_peer(
        svc->msg_processor->net_mgr, &endpoint, pairing->peer_noise_pubkey,
        &matched, session_out);
    bool resources_admitted = observation != BOOT_MESH_ROUTE_OBS_NONE ||
                              route_resources_admit(svc);

    route_lock();
    struct mesh_route_slot *slot = route_slot(pairing->pairing_id, &endpoint,
                                               monotonic_ms);
    enum boot_mesh_route_result result = slot
        ? route_step_locked(slot, observation, resources_admitted,
                            monotonic_ms, svc->connman)
        : BOOT_MESH_ROUTE_BUSY;
    zcl_mutex_unlock(&g_route_lock);
    if (result == BOOT_MESH_ROUTE_ACQUIRED && netbase_onlynet_onion())
        result = BOOT_MESH_ROUTE_UNAVAILABLE;
    if (result == BOOT_MESH_ROUTE_ACQUIRED) {
        *peer_out = matched;
    } else if (matched) {
        p2p_node_release(matched);
    }
    return result;
}

void boot_mesh_route_reset(void)
{
    route_lock();
    memset(g_routes, 0, sizeof(g_routes));
    zcl_mutex_unlock(&g_route_lock);
}

#ifdef ZCL_TESTING
enum boot_mesh_route_result boot_mesh_route_test_step(
    const char pairing_id[65], const struct net_address *endpoint,
    enum boot_mesh_route_observation observation, bool resource_admitted,
    uint64_t monotonic_ms, struct connman *connman, uint8_t *attempts_out)
{
    if (!pairing_id || strlen(pairing_id) != 64 || !endpoint || !connman ||
        !attempts_out || monotonic_ms == 0)
        return BOOT_MESH_ROUTE_UNAVAILABLE;
    route_lock();
    struct mesh_route_slot *slot = route_slot(pairing_id, endpoint,
                                               monotonic_ms);
    enum boot_mesh_route_result result = slot
        ? route_step_locked(slot, observation, resource_admitted, monotonic_ms,
                            connman)
        : BOOT_MESH_ROUTE_BUSY;
    *attempts_out = slot && slot->used ? slot->attempts : 0;
    zcl_mutex_unlock(&g_route_lock);
    return result;
}
#endif

static bool mesh_select_transport_session(
    struct net_manager *nm, const uint8_t peer_noise[32],
    bool direct, struct noise_transport_snapshot *session_out)
{
    struct p2p_node *chosen =
        boot_mesh_find_transport_peer(nm, peer_noise, direct, session_out);
    if (!chosen)
        return false;
    p2p_node_release(chosen);
    return true;
}

static enum boot_mesh_session_result mesh_select_onion_session(
    struct net_manager *nm, const uint8_t peer_noise[32],
    struct noise_transport_snapshot *session_out, bool onlynet_onion)
{
    if (nm && session_out &&
        mesh_select_transport_session(nm, peer_noise, false, session_out))
        return BOOT_MESH_SESSION_OK;
    return onlynet_onion ? BOOT_MESH_SESSION_UNAVAILABLE_ONION_ONLY
                         : BOOT_MESH_SESSION_NOT_CONNECTED;
}

enum boot_mesh_session_result boot_mesh_select_onion_session(
    struct net_manager *nm, const uint8_t peer_noise[32], uint64_t required_cap,
    struct noise_transport_snapshot *session_out)
{
    if (!boot_mesh_new_session_admitted(peer_noise, required_cap))
        return BOOT_MESH_SESSION_ADMISSION_REFUSED;
    return mesh_select_onion_session(nm, peer_noise, session_out, netbase_onlynet_onion());
}

static void mesh_session_tracker_init(struct directlink_route_tracker *tracker,
                                      const uint8_t peer_noise[32])
{
    struct directlink_route_config config;
    directlink_route_config_default(&config);
    config.compare_transport_rtt = true;
    /* Selectors run on demand. Idle time is independent of network changes. */
    config.sleep_jump_ms = 0;
    directlink_route_tracker_init(tracker, &config, peer_noise);
}

/* Call only with g_route_lock held. Prefer empty entries, then evict the
 * least recently evaluated peer. OPEN feedback never creates an entry. */
static struct mesh_session_route *mesh_session_route_locked(
    const uint8_t peer_noise[32], bool create)
{
    struct mesh_session_route *oldest = &g_session_routes[0];
    for (size_t i = 0; i < MESH_SESSION_ROUTE_MAX; i++) {
        struct mesh_session_route *entry = &g_session_routes[i];
        const struct directlink_route_tracker *tracker = &entry->tracker;
        if (tracker->initialized && memcmp(tracker->peer_identity, peer_noise, 32) == 0)
            return entry;
        if (!tracker->initialized || tracker->last_eval_ms < oldest->tracker.last_eval_ms)
            oldest = entry;
    }
    if (!create)
        return NULL;
    *oldest = (struct mesh_session_route){0};
    mesh_session_tracker_init(&oldest->tracker, peer_noise);
    return oldest;
}

static uint64_t mesh_session_next_order(void)
{
    return atomic_fetch_add_explicit(&g_session_capture_order, 1, memory_order_relaxed) + 1;
}

static void mesh_session_routes_reset_locked(void)
{
    g_session_reset_order = mesh_session_next_order();
    memset(g_session_routes, 0, sizeof(g_session_routes));
}

void boot_mesh_session_routes_reset(void)
{
    route_lock();
    mesh_session_routes_reset_locked();
    zcl_mutex_unlock(&g_route_lock);
}

void boot_mesh_route_on_network_change(uint64_t generation, uint32_t events, void *ctx)
{
    (void)ctx;
    const uint32_t refresh = ZCL_NET_CHANGE_INTERFACE | ZCL_NET_CHANGE_ROUTE |
                             ZCL_NET_CHANGE_ADDRESS | ZCL_NET_CHANGE_POWER_RESUME;
    if (generation == 0 || !(events & refresh))
        return;

    route_lock();
    for (size_t i = 0; i < BOOT_MESH_ROUTE_MAX; i++) {
        struct mesh_route_slot *slot = &g_routes[i];
        /* Identity and downgrade refusals still bind across a network change. */
        if (!slot->terminal || slot->terminal_result == BOOT_MESH_ROUTE_EXHAUSTED)
            memset(slot, 0, sizeof(*slot));
    }
    mesh_session_routes_reset_locked();
    zcl_mutex_unlock(&g_route_lock);
    boot_mesh_redial_wake();
}

static bool mesh_network_close(struct mesh_network_watch *watch)
{
    struct network_change_error error;
    if (watch->port.close(&watch->port.self, &error)) {
        free(watch);
        return true;
    }
    LOG_WARN("net.mesh_route", "%s failed (%lu)", error.operation, error.native_code);
    return false;
}

static void mesh_network_retire(struct mesh_network_watch *watch)
{
    watch->next = g_network_retired;
    g_network_retired = watch;
}

static void mesh_network_retry_cleanup(void)
{
    struct mesh_network_watch **link = &g_network_retired;
    while (*link) {
        struct mesh_network_watch *watch = *link;
        struct mesh_network_watch *next = watch->next;
        if (mesh_network_close(watch))
            *link = next;
        else
            link = &watch->next;
    }
}

void boot_mesh_route_network_stop(void)
{
    mesh_network_retry_cleanup();
    struct mesh_network_watch *watch = g_network_change;
    g_network_change = NULL;
    if (watch && !mesh_network_close(watch))
        mesh_network_retire(watch);
}

void boot_mesh_route_network_start(void)
{
    if (g_network_change)
        return;
    mesh_network_retry_cleanup();
    struct network_change_port port = network_change_default();
    if (!port.open)
        return;
    struct mesh_network_watch *watch = zcl_calloc(1, sizeof(*watch), "mesh network watch");
    if (!watch)
        return;
    watch->port = port;
    struct network_change_error error;
    if (port.open(&watch->port.self, boot_mesh_route_on_network_change, NULL, &error)) {
        g_network_change = watch;
        return;
    }
    LOG_WARN("net.mesh_route", "%s failed (%lu)", error.operation, error.native_code);
    if (watch->port.self)
        mesh_network_retire(watch);
    else
        free(watch);
}

#ifdef ZCL_NETWORK_CHANGE_ACCEPTANCE
void *boot_mesh_route_network_acceptance_watch(void)
{
    return g_network_change ? g_network_change->port.self : NULL;
}
#endif

#ifdef ZCL_TESTING
static _Thread_local uint64_t g_session_test_mono_ms;

void boot_mesh_session_test_time(uint64_t monotonic_ms)
{
    g_session_test_mono_ms = monotonic_ms;
    if (!monotonic_ms)
        boot_mesh_session_routes_reset();
}

void boot_mesh_session_test_direct(const uint8_t peer_noise[32], uint64_t *serial,
                                   uint64_t *generation, uint64_t *rtt_us)
{
    route_lock();
    const struct mesh_session_route *entry = mesh_session_route_locked(peer_noise, false);
    *serial = entry ? entry->direct.serial : 0;
    *generation = entry ? entry->direct.generation : 0;
    *rtt_us = entry ? entry->tracker.candidates[DIRECTLINK_TRANSPORT_DIRECT_TCP].sample.rtt_us
                    : DIRECTLINK_ROUTE_RTT_UNKNOWN;
    zcl_mutex_unlock(&g_route_lock);
}
#endif

static uint64_t mesh_session_now_ms(void)
{
#ifdef ZCL_TESTING
    if (g_session_test_mono_ms)
        return g_session_test_mono_ms;
#endif
    int64_t now = platform_time_monotonic_ms();
    return now > 0 ? (uint64_t)now : 0;
}

static struct directlink_route_sample mesh_session_sample(
    const uint8_t peer_noise[32], const struct noise_transport_snapshot *session,
    enum mesh_ping_transport transport, uint64_t now)
{
    struct directlink_route_sample sample = {
        .available = session->established,
        .reachable = session->established,
        .rtt_us = DIRECTLINK_ROUTE_RTT_UNKNOWN,
        .observed_at_ms = now,
    };
    struct mesh_ping_observation observation;
    if (session->established &&
        mesh_ping_last_observation(peer_noise, transport, now, &observation) &&
        observation.connection_serial == session->connection_serial &&
        observation.connection_generation == session->connection_generation) {
        sample.rtt_us = observation.rtt_us;
        sample.rtt_observed_at_ms = observation.observed_mono_ms;
    }
    return sample;
}

static bool mesh_session_identity_matches(struct mesh_session_identity identity,
                                          const struct noise_transport_snapshot *session)
{
    return identity.serial == session->connection_serial &&
           identity.generation == session->connection_generation;
}

static void mesh_reset_session_confirmations(
    const struct mesh_session_route *entry, struct directlink_route_tracker *tracker,
    const struct noise_transport_snapshot *tcp, const struct noise_transport_snapshot *onion)
{
    if (!entry || (mesh_session_identity_matches(entry->direct, tcp) &&
                   mesh_session_identity_matches(entry->onion, onion)))
        return;
    /* A confirmation compares the challenger with the incumbent session. */
    tracker->candidates[DIRECTLINK_TRANSPORT_DIRECT_TCP].improving_samples = 0;
    tracker->candidates[DIRECTLINK_TRANSPORT_ONION].improving_samples = 0;
}

static void mesh_refresh_session_samples(struct directlink_route_tracker *tracker,
                                         const struct directlink_route_sample *tcp,
                                         const struct directlink_route_sample *onion)
{
    const enum directlink_transport direct = DIRECTLINK_TRANSPORT_DIRECT_TCP;
    const struct directlink_route_candidate *candidate = &tracker->candidates[direct];
    if (!tcp->available && candidate->sample.available &&
        candidate->consecutive_failures == 0)
        directlink_route_record_failure(tracker, direct, tcp->observed_at_ms);

    /* Compare fresh challenger evidence against the current capture. */
    if (tracker->current == DIRECTLINK_TRANSPORT_ONION) {
        directlink_route_refresh_sample(tracker, DIRECTLINK_TRANSPORT_ONION, onion);
        directlink_route_refresh_sample(tracker, direct, tcp);
    } else {
        directlink_route_refresh_sample(tracker, direct, tcp);
        directlink_route_refresh_sample(tracker, DIRECTLINK_TRANSPORT_ONION, onion);
    }
}

static bool mesh_score_sessions(
    const uint8_t peer_noise[32], const struct noise_transport_snapshot *tcp,
    const struct noise_transport_snapshot *onion, uint64_t now, uint64_t capture_order,
    struct directlink_route_decision *decision, bool inspect)
{
    struct directlink_route_sample tcp_sample =
        mesh_session_sample(peer_noise, tcp, MESH_PING_TRANSPORT_DIRECT_TCP, now);
    struct directlink_route_sample onion_sample =
        mesh_session_sample(peer_noise, onion, MESH_PING_TRANSPORT_ONION, now);
    const struct directlink_policy policy = {
        .scope_setting[DIRECTLINK_SCOPE_INTRA_FLEET] = DIRECTLINK_SETTING_DIRECT_ALLOWED,
    };
    struct directlink_peer peer = {.paired = true, .scope = DIRECTLINK_SCOPE_INTRA_FLEET};
    memcpy(peer.identity, peer_noise, 32);

    route_lock();
    if (!inspect && capture_order <= g_session_reset_order) {
        zcl_mutex_unlock(&g_route_lock);
        return false;
    }
    struct mesh_session_route *entry = mesh_session_route_locked(peer_noise, !inspect);
    struct directlink_route_tracker local_tracker;
    struct directlink_route_tracker *tracker = &local_tracker;
    if (!entry)
        mesh_session_tracker_init(tracker, peer_noise);
    else if (inspect)
        local_tracker = entry->tracker;
    else
        tracker = &entry->tracker;
    /* A capture already in flight during a tracker update can still route
     * using its own sessions and the current hold and cooldown state. */
    bool superseded = !inspect && (capture_order <= entry->capture_order ||
                                   now < tracker->last_eval_ms);
    if (superseded) {
        local_tracker = *tracker;
        tracker = &local_tracker;
    }
    mesh_reset_session_confirmations(entry, tracker, tcp, onion);
    if (now < tracker->last_eval_ms)
        now = tracker->last_eval_ms;
    tcp_sample.observed_at_ms = now;
    onion_sample.observed_at_ms = now;
    if (superseded) {
        tracker->candidates[DIRECTLINK_TRANSPORT_DIRECT_TCP].sample = tcp_sample;
        tracker->candidates[DIRECTLINK_TRANSPORT_ONION].sample = onion_sample;
    } else {
        if (!inspect) {
            entry->capture_order = mesh_session_next_order();
            entry->direct = (struct mesh_session_identity){
                .serial = tcp->connection_serial,
                .generation = tcp->connection_generation,
            };
            entry->onion = (struct mesh_session_identity){
                .serial = onion->connection_serial,
                .generation = onion->connection_generation,
            };
        }
        mesh_refresh_session_samples(tracker, &tcp_sample, &onion_sample);
    }
    /* Only established sessions are candidates. Relay selection belongs to
     * the caller's relay service, which does not provide a target snapshot. */
    *decision = directlink_route_select(tracker, &policy, &peer, now);
    zcl_mutex_unlock(&g_route_lock);
    return true;
}

static enum boot_mesh_session_result mesh_select_captured_session(
    const uint8_t peer_noise[32], const struct noise_transport_snapshot *tcp,
    const struct noise_transport_snapshot *onion, uint64_t order,
    struct noise_transport_snapshot *session_out, bool *direct_out,
    bool allow_degraded_tcp)
{
    if (netbase_onlynet_onion()) {
        if (!onion->established)
            return BOOT_MESH_SESSION_UNAVAILABLE_ONION_ONLY;
        *session_out = *onion;
        return BOOT_MESH_SESSION_OK;
    }
    struct directlink_route_decision decision;
    if (!mesh_score_sessions(peer_noise, tcp, onion, mesh_session_now_ms(), order,
                             &decision, g_inspect_relay_candidate))
        return BOOT_MESH_SESSION_UNAVAILABLE;
    if (decision.selected == DIRECTLINK_TRANSPORT_ONION) {
        *session_out = *onion;
        return BOOT_MESH_SESSION_OK;
    }
    bool use_tcp = decision.selected == DIRECTLINK_TRANSPORT_DIRECT_TCP ||
                   (allow_degraded_tcp && tcp->established && !onion->established);
    if (!use_tcp)
        return tcp->established || onion->established ? BOOT_MESH_SESSION_UNAVAILABLE
                                                      : BOOT_MESH_SESSION_NOT_CONNECTED;
    *session_out = *tcp;
    if (direct_out)
        *direct_out = true;
    return BOOT_MESH_SESSION_OK;
}

#ifdef ZCL_TESTING
uint64_t boot_mesh_session_test_capture_order(void)
{
    return mesh_session_next_order();
}

enum boot_mesh_session_result boot_mesh_session_test_select(
    const struct noise_transport_snapshot *tcp, uint64_t capture_order,
    struct noise_transport_snapshot *session_out)
{
    const struct noise_transport_snapshot onion = {0};
    return mesh_select_captured_session(tcp->remote_static, tcp, &onion, capture_order,
                                        session_out, NULL, false);
}
#endif

enum boot_mesh_session_result boot_mesh_select_session(
    struct net_manager *nm, const uint8_t peer_noise[32], uint64_t required_cap,
    struct noise_transport_snapshot *session_out, bool *direct_out,
    bool allow_degraded_tcp)
{
    if (direct_out)
        *direct_out = false;
    if (!boot_mesh_new_session_admitted(peer_noise, required_cap))
        return BOOT_MESH_SESSION_ADMISSION_REFUSED;
    if (netbase_onlynet_onion())
        return mesh_select_onion_session(nm, peer_noise, session_out, true);
    if (!nm || !session_out)
        return BOOT_MESH_SESSION_NOT_CONNECTED;

    /* Also order captures within one clock tick, including missing sessions. */
    uint64_t order = g_inspect_relay_candidate ? 0 : mesh_session_next_order();
    struct noise_transport_snapshot tcp = {0}, onion = {0};
    mesh_select_transport_session(nm, peer_noise, true, &tcp);
    mesh_select_transport_session(nm, peer_noise, false, &onion);
    enum boot_mesh_session_result selected = mesh_select_captured_session(
        peer_noise, &tcp, &onion, order, session_out, direct_out, allow_degraded_tcp);
    if (!netbase_onlynet_onion())
        return selected;
    if (direct_out)
        *direct_out = false;
    return boot_mesh_select_onion_session(nm, peer_noise, required_cap, session_out);
}

bool boot_mesh_route_status(struct net_manager *nm, const uint8_t peer_noise[32],
                            uint64_t now_ms,
                            struct noise_transport_snapshot *session_out,
                            bool *direct_out, const char **reason_out)
{
    *direct_out = false;
    *reason_out = "no_session";
    if (!nm)
        return false;
    if (!boot_mesh_new_session_admitted(peer_noise, MESH_PAIRING_CAP_STATUS_READ)) {
        *reason_out = "admission_refused";
        return false;
    }
    struct noise_transport_snapshot tcp = {0}, onion = {0};
    mesh_select_transport_session(nm, peer_noise, false, &onion);
    bool onion_only = netbase_onlynet_onion();
    struct directlink_route_decision decision = {0};
    if (!onion_only) {
        mesh_select_transport_session(nm, peer_noise, true, &tcp);
        (void)mesh_score_sessions(peer_noise, &tcp, &onion, now_ms, 0, &decision, true);
    }
    if (onion_only || netbase_onlynet_onion()) {
        *reason_out = directlink_route_reason_label(DIRECTLINK_ROUTE_POLICY_ONION_ONLY);
        *session_out = onion;
        return onion.established;
    }
    *reason_out = directlink_route_reason_label(decision.reason);
    *direct_out = decision.selected == DIRECTLINK_TRANSPORT_DIRECT_TCP;
    *session_out = *direct_out ? tcp : onion;
    return (*direct_out || decision.selected == DIRECTLINK_TRANSPORT_ONION) &&
           session_out->established;
}

void boot_mesh_record_session_open(const struct noise_transport_snapshot *session,
                                   bool direct, enum mesh_stream_refusal result)
{
    if (!session || !session->established || !direct || netbase_onlynet_onion())
        return;
    bool failure = result == MESH_STREAM_REFUSED_PEER_NOT_CONNECTED ||
                   result == MESH_STREAM_REFUSED_UNAVAILABLE;
    if (!failure && result != MESH_STREAM_OK)
        return;
    uint64_t now = mesh_session_now_ms();
    route_lock();
    struct mesh_session_route *entry =
        mesh_session_route_locked(session->remote_static, false);
    if (entry && mesh_session_identity_matches(entry->direct, session) &&
        entry->tracker.candidates[DIRECTLINK_TRANSPORT_DIRECT_TCP].sample.available) {
        const enum directlink_transport tcp = DIRECTLINK_TRANSPORT_DIRECT_TCP;
        if (failure) {
            directlink_route_record_failure(&entry->tracker, tcp, now);
        } else {
            struct directlink_route_sample sample = entry->tracker.candidates[tcp].sample;
            sample.observed_at_ms = now;
            sample.reachable = true;
            directlink_route_record_sample(&entry->tracker, tcp, &sample);
        }
    }
    zcl_mutex_unlock(&g_route_lock);
}
