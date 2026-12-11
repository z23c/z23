/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * SPDX-License-Identifier: Apache-2.0
 * purpose: Automatic 1-hop "rel" NAT-traversal fallback for Mesh VPN SOCKS5
 * and TCP tunnels (Direct -> Tor -> 1-hop Relay). The relay sees a service
 * selector and ciphertext, including an encrypted ZTUN open and target port.
 * RFC 9257 and RFC 8446 PSK threat model: confidentiality and integrity against
 * the relay, with symmetric forward secrecy for erased record epochs given
 * traffic-state disclosure alone. The pairing PSK can recover recorded sessions.
 * The ratchet provides no post-compromise recovery after endpoint disclosure.
 *
 * LOCK ORDER: g_vpn_lock -> g_stream_lock -> (g_tun_lock | g_relay_lock | g_rtun_lock).
 * g_rtun_lock is strictly disjoint from g_tun_lock and g_relay_lock: never
 * call mesh_relay_*(), mesh_tunnel_*(), db_*(), or net_mgr helpers while
 * holding g_rtun_lock.
 */

// one-result-type-ok:closed-security-verdict — tunnel relay verdicts mirror
// mesh_tunnel and mesh_stream closed status enums.

#include "mesh_tunnel_internal.h"
#include "mesh_tunnel_relay_crypto.h"
#include "mesh_relay_internal.h"

#include "base/bytes.h"
#include "base/cleanse.h"
#include "config/runtime.h"
#include "crypto/sha3.h"
#include "models/mesh_pairing.h"
#include "net/net.h"
#include "net/netbase.h"
#include "platform/socket_compat.h"
#include "platform/time_compat.h"
#include "util/log_macros.h"
#include "util/sync.h"
#include "util/thread_registry.h"

#include <stdatomic.h>
#include <stdio.h>
#include <string.h>

#define RTUN_TAG "net.mesh_tunnel_relay"
#define MESH_TUNNEL_RELAY_MAX 16u
#define RTUN_RECHECK_MS 30000
#define RTUN_HANDSHAKE_MS 10000
#define RTUN_RECORD_OVERHEAD (MESH_STREAM_E2E_HEADER_SIZE + SHAKE_WRAP_TAG_SIZE)
#define RTUN_DRAIN_MS 5000
#define RTUN_ROUTING_HEADER_LEN 8u
#define RTUN_READ_BURST_MAX 8u
#define RTUN_POLL_TERMINAL (POLLERR | POLLHUP | POLLNVAL)

struct rtun_slot {
    bool used;
    bool is_acceptor;
    bool opened;
    bool ready;
    bool demux_credited;
    bool connecting;
    bool local_eof;
    bool local_hangup;
    bool remote_closed;
    bool remote_fin;
    bool write_shutdown;
    bool close_wanted;
    bool close_submitted;
    uint32_t handle;
    platform_socket_t sock;
    uint64_t listener_id;
    uint8_t origin_pub[32];
    char peer_id[65];
    uint64_t generation;
    uint8_t credential_hash[32];
    struct node_db *ndb;
    uint16_t target_port;
    int64_t next_recheck_ms;
    int64_t drain_deadline_ms;
    uint8_t hdr[RTUN_ROUTING_HEADER_LEN];
    struct mesh_stream_e2e e2e;
    uint8_t prefix[32];
    uint32_t prefix_len;
    uint32_t prefix_off;
    struct mesh_receive_ring receive;
};

static struct rtun_slot g_rtuns[MESH_TUNNEL_RELAY_MAX];
/* Owned by the sole socket worker. */
static uint8_t g_rtun_read_buffer[MESH_TUNNEL_READ_CHUNK];
static zcl_mutex_t g_rtun_lock;
static _Atomic int g_rtun_lock_state;
/* Lifecycle calls serialize separately. Socket ownership transfers to the
 * worker once a slot is opened. Shutdown takes it back after joining. */
static pthread_mutex_t g_rtun_lifecycle = PTHREAD_MUTEX_INITIALIZER;
static pthread_t g_rtun_thread;
static bool g_rtun_started;
static bool g_rtun_running; /* g_rtun_lock */
static platform_socket_t g_rtun_wake[2] = {
    PLATFORM_SOCKET_INVALID, PLATFORM_SOCKET_INVALID,
};
static bool g_rtun_wake_pending;
static const uint8_t k_rtun_ack = 1;

#ifdef ZCL_TESTING
static zcl_cond_t g_rtun_test_processed;
static bool g_rtun_test_sync;
static bool g_rtun_test_poll_armed;
static bool g_rtun_test_fin_sent;
static uint64_t g_rtun_test_requested;
static uint64_t g_rtun_test_completed;
static struct node_db *g_rtun_test_accept_db;
static struct node_db *g_rtun_test_initiate_db;
static uint8_t g_rtun_test_accept_pub[32];
static bool g_rtun_test_pause_writes;
static int64_t g_rtun_test_drain_advance_ms;
#endif

static void rtun_lock(void)
{
    if (atomic_load_explicit(&g_rtun_lock_state, memory_order_acquire) != 2) {
        int expected = 0;
        if (atomic_compare_exchange_strong_explicit(
                &g_rtun_lock_state, &expected, 1, memory_order_acq_rel,
                memory_order_acquire)) {
            zcl_mutex_init(&g_rtun_lock);
#ifdef ZCL_TESTING
            zcl_cond_init(&g_rtun_test_processed);
#endif
            atomic_store_explicit(&g_rtun_lock_state, 2, memory_order_release);
        } else {
            while (atomic_load_explicit(&g_rtun_lock_state,
                                        memory_order_acquire) != 2) {
            }
        }
    }
    zcl_mutex_lock(&g_rtun_lock);
}

static void rtun_unlock(void)
{
    zcl_mutex_unlock(&g_rtun_lock);
}

static void rtun_wake_locked(void)
{
    if (g_rtun_wake_pending || g_rtun_wake[1] == PLATFORM_SOCKET_INVALID)
        return;
    const uint8_t byte = 1;
    int sent;
    int error = 0;
    do {
        sent = platform_socket_send(g_rtun_wake[1], &byte, 1);
        if (sent <= 0)
            error = platform_socket_last_error();
    } while (sent < 0 && platform_socket_error_interrupted(error));
    if (sent == 1) {
        g_rtun_wake_pending = true;
    } else {
        LOG_ERROR(RTUN_TAG, "readiness wake failed: %d", error);
        g_rtun_running = false;
        (void)platform_socket_shutdown_both(g_rtun_wake[1]);
    }
}

static void rtun_sock_close(platform_socket_t *sock)
{
    if (*sock == PLATFORM_SOCKET_INVALID)
        return;
    (void)platform_socket_shutdown_both(*sock);
    (void)platform_socket_close(*sock);
    *sock = PLATFORM_SOCKET_INVALID;
}

static void rtun_slot_clear_locked(struct rtun_slot *s)
{
    mesh_stream_e2e_destroy(&s->e2e);
    mesh_receive_ring_clear(&s->receive);
    memory_cleanse(s, sizeof(*s));
    s->sock = PLATFORM_SOCKET_INVALID;
}

static struct rtun_slot *rtun_find_locked(uint32_t handle)
{
    if (handle == 0)
        return NULL;
    for (size_t i = 0; i < MESH_TUNNEL_RELAY_MAX; i++)
        if (g_rtuns[i].used && g_rtuns[i].handle == handle)
            return &g_rtuns[i];
    return NULL;
}

static struct rtun_slot *rtun_alloc_locked(void)
{
    for (size_t i = 0; i < MESH_TUNNEL_RELAY_MAX; i++)
        if (!g_rtuns[i].used) {
            rtun_slot_clear_locked(&g_rtuns[i]);
            g_rtuns[i].used = true;
            return &g_rtuns[i];
        }
    return NULL;
}

static bool rtun_retry_later(void);
static void rtun_release_slots(void);
static bool rtun_flush_buf(platform_socket_t sock, const uint8_t *buf,
                           uint32_t len, uint32_t *off_inout);

static uint32_t rtun_flush_slot_locked(struct rtun_slot *s)
{
    if (!s || !s->ready || !s->opened || s->connecting || s->close_wanted ||
        s->sock == PLATFORM_SOCKET_INVALID)
        return 0;
#ifdef ZCL_TESTING
    if (g_rtun_test_pause_writes)
        return 0;
#endif
    if (!rtun_flush_buf(s->sock, s->prefix, s->prefix_len, &s->prefix_off)) {
        s->close_wanted = true;
        return 0;
    }
    struct mesh_receive_ring *ring = &s->receive;
    if (s->prefix_off != s->prefix_len || !ring->length)
        return 0;
    uint32_t span = mesh_receive_ring_span(ring);
    if (span > MESH_TUNNEL_READ_CHUNK)
        span = MESH_TUNNEL_READ_CHUNK;
    int sent = platform_socket_send(s->sock, ring->data + ring->offset, span);
    if (sent <= 0) {
        s->close_wanted = sent == 0 || !rtun_retry_later();
        return 0;
    }
    mesh_receive_ring_consume(ring, (uint32_t)sent);
    return s->remote_closed ? 0 : (uint32_t)sent;
}

/* Stream callbacks run under g_stream_lock with g_relay_lock free. */

static bool rtun_check_authority(uint32_t handle, bool check_allow);
static void rtun_abort(uint32_t handle);

static enum mesh_stream_refusal rtun_reserve(uint32_t handle, struct rtun_setup *setup,
                                    bool acceptor, const uint8_t *header)
{
    rtun_lock();
    struct rtun_slot *s = NULL;
    if (g_rtun_running)
        s = acceptor ? rtun_alloc_locked() : rtun_find_locked(handle);
    if (s && (s->close_wanted || s->remote_closed))
        s = NULL;
    if (s) {
        s->handle = handle;
        s->is_acceptor = acceptor;
        s->e2e = setup->e2e;
        s->ndb = setup->ndb;
        s->generation = setup->row.revocation_generation;
        memcpy(s->credential_hash, setup->credential_hash, sizeof(s->credential_hash));
        memcpy(s->origin_pub, setup->row.peer_noise_pubkey, sizeof(s->origin_pub));
        memcpy(s->peer_id, setup->row.pairing_id, sizeof(s->peer_id));
        if (header)
            memcpy(s->hdr, header, sizeof(s->hdr));
        s->next_recheck_ms = platform_time_monotonic_ms() + RTUN_HANDSHAKE_MS;
        rtun_wake_locked();
    }
    enum mesh_stream_refusal result = s ? MESH_STREAM_OK :
        (g_rtun_running ? MESH_STREAM_REFUSED_CAP : MESH_STREAM_REFUSED_UNAVAILABLE);
    rtun_unlock();
    mesh_stream_e2e_destroy(&setup->e2e);
    memory_cleanse(setup->credential_hash, sizeof(setup->credential_hash));
    /* A commit between loading the credential and publishing the slot could
     * have missed it. Once published, the observer can see it. */
    if (result == MESH_STREAM_OK &&
        setup->pairing_revision != atomic_load(&db_mesh_pairing_bandwidth_state()->revision) &&
        !rtun_check_authority(handle, false)) {
        rtun_abort(handle);
        return MESH_STREAM_REFUSED_PEER_UNPAIRED;
    }
    return result;
}

static void rtun_abort_locked(struct rtun_slot *s)
{
    s->close_wanted = true;
    mesh_stream_e2e_destroy(&s->e2e);
    memory_cleanse(s->credential_hash, sizeof(s->credential_hash));
    memory_cleanse(s->hdr, sizeof(s->hdr));
    memory_cleanse(s->prefix, sizeof(s->prefix));
    mesh_receive_ring_clear(&s->receive);
    /* End local I/O now. The poll worker still owns descriptor close so a
     * descriptor in its snapshot cannot be freed and reused underneath it. */
    if (s->sock != PLATFORM_SOCKET_INVALID)
        (void)platform_socket_shutdown_both(s->sock);
    rtun_wake_locked();
}

static void rtun_abort(uint32_t handle)
{
    rtun_lock();
    struct rtun_slot *s = rtun_find_locked(handle);
    if (s)
        rtun_abort_locked(s);
    rtun_unlock();
    (void)mesh_relay_abort(handle);
}

static bool rtun_on_deliver(const uint8_t origin_pubkey[32],
                            const uint8_t relay_pubkey[32],
                            uint32_t handle, void *ctx)
{
    (void)relay_pubkey;
    (void)ctx;
    if (!origin_pubkey || handle == 0)
        return false;
    uint8_t local[32];
    struct node_db *ndb = app_runtime_node_db();
    if (!relay_local_pubkey(local))
        return false;
#ifdef ZCL_TESTING
    if (g_rtun_test_accept_db) {
        ndb = g_rtun_test_accept_db;
        memcpy(local, g_rtun_test_accept_pub, sizeof(local));
    }
#endif
    struct rtun_setup setup = {0};
    if (!mesh_tunnel_relay_start_session(&setup, false, local, origin_pubkey, ndb, NULL)) {
        mesh_stream_e2e_destroy(&setup.e2e);
        return false;
    }
    return rtun_reserve(handle, &setup, true, NULL) == MESH_STREAM_OK;
}

static uint32_t rtun_receive_capacity(uint32_t handle,
                                      const uint8_t peer_static[32],
                                      struct mesh_receive_ring *initial,
                                      bool is_client, void *ctx)
{
    (void)ctx;
    rtun_lock();
    struct rtun_slot *s = g_rtun_running ? rtun_find_locked(handle) : NULL;
    bool reserve = !s && g_rtun_running && initial && is_client;
    if (reserve) {
        s = rtun_alloc_locked();
        if (s)
            s->handle = handle;
    }
    uint32_t capacity = 0;
    if (s && !s->remote_closed && !s->close_wanted) {
        if (initial)
            (void)mesh_receive_ring_move(initial, &s->receive);
        else
            (void)mesh_receive_ring_grow(&s->receive, peer_static);
        capacity = s->receive.capacity;
        if (reserve && !capacity)
            rtun_slot_clear_locked(s);
    }
    rtun_unlock();
    return capacity;
}

static platform_socket_t rtun_dial_loopback(uint16_t port, bool *connecting_out)
{
    *connecting_out = false;
    platform_socket_t sock =
        platform_socket_open(AF_INET, SOCK_STREAM, 0, true, true);
    if (sock == PLATFORM_SOCKET_INVALID)
        return PLATFORM_SOCKET_INVALID;
    (void)platform_socket_set_no_delay(sock, true);
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = htonl(0x7f000001u);
    if (platform_socket_connect(sock, (struct sockaddr *)&addr,
                                sizeof(addr)) != 0) {
        if (!platform_socket_error_in_progress(platform_socket_last_error())) {
            rtun_sock_close(&sock);
            return PLATFORM_SOCKET_INVALID;
        }
        *connecting_out = true;
    }
    return sock;
}

static bool rtun_check_authority(uint32_t handle, bool check_allow)
{
    uint8_t peer[32], credential_hash[32];
    char id[65];
    uint64_t generation;
    uint16_t port;
    struct node_db *ndb;
    rtun_lock();
    struct rtun_slot *s = rtun_find_locked(handle);
    if (!s || s->close_wanted) {
        rtun_unlock();
        return false;
    }
    memcpy(peer, s->origin_pub, sizeof(peer));
    memcpy(id, s->peer_id, sizeof(id));
    memcpy(credential_hash, s->credential_hash, sizeof(credential_hash));
    generation = s->generation;
    port = s->is_acceptor ? s->target_port : 0;
    ndb = s->ndb;
    rtun_unlock();

    struct db_mesh_pairing row;
    struct mesh_pairing_relay_credential credential = {0};
    int rc = db_mesh_pairing_relay_load_committed(ndb, peer, mesh_tunnel_now_unix(),
                                                  &row, &credential);
    if (rc < 0) {
        /* An outer transaction is open; defer until it commits or rolls back. */
        memory_cleanse(&credential, sizeof(credential));
        memory_cleanse(credential_hash, sizeof(credential_hash));
        rtun_lock();
        struct rtun_slot *defer = rtun_find_locked(handle);
        if (defer && !defer->close_wanted)
            defer->next_recheck_ms = 0;
        rtun_unlock();
        return true;
    }
    bool ok = rc > 0 && generation == credential.generation &&
              strcmp(id, row.pairing_id) == 0;
    uint8_t current_hash[32];
    sha3_256(credential.secret, sizeof(credential.secret), current_hash);
    ok = ok && memcmp(credential_hash, current_hash, sizeof(current_hash)) == 0;
    memory_cleanse(&credential, sizeof(credential));
    memory_cleanse(credential_hash, sizeof(credential_hash));
    memory_cleanse(current_hash, sizeof(current_hash));
    return ok && (!check_allow || !port || mesh_tunnel_recheck_inbound(peer, id, port));
}

static bool rtun_seal_send(uint32_t handle, const uint8_t *data, size_t len)
{
    uint8_t wire[MESH_STREAM_E2E_WIRE_MAX];
    size_t written;
    rtun_lock();
    struct rtun_slot *s = rtun_find_locked(handle);
    bool ok = s && !s->close_wanted && !s->remote_closed &&
        mesh_stream_e2e_seal(&s->e2e, data, len, wire, sizeof(wire), &written);
    rtun_unlock();
    return ok && mesh_relay_send(handle, wire, written);
}

static bool rtun_finish_acceptor_open(uint32_t handle, const uint8_t hdr[RTUN_ROUTING_HEADER_LEN])
{
    uint8_t origin_pub[32];
    rtun_lock();
    struct rtun_slot *s = rtun_find_locked(handle);
    if (s)
        memcpy(origin_pub, s->origin_pub, sizeof(origin_pub));
    rtun_unlock();
    uint16_t port = 0;
    char peer_id[65];
    if (!s || !mesh_tunnel_decode_open_hdr(hdr, RTUN_ROUTING_HEADER_LEN, &port) ||
        mesh_tunnel_admit_inbound(origin_pub, port, peer_id) != MESH_TUNNEL_OK)
        return false;

    rtun_lock();
    s = rtun_find_locked(handle);
    bool accept = g_rtun_running && s && !s->opened && !s->close_wanted &&
                  !s->remote_closed && strcmp(peer_id, s->peer_id) == 0;
    if (accept) {
        s->sock = rtun_dial_loopback(port, &s->connecting);
        accept = s->sock != PLATFORM_SOCKET_INVALID;
        s->opened = accept;
        s->target_port = port;
    }
    rtun_unlock();
    if (!accept || !rtun_seal_send(handle, &k_rtun_ack, sizeof(k_rtun_ack)))
        return false;

    rtun_lock();
    s = rtun_find_locked(handle);
    if (s) {
        s->ready = true;
        s->next_recheck_ms = platform_time_monotonic_ms() + RTUN_RECHECK_MS;
        rtun_wake_locked();
    }
    rtun_unlock();
    mesh_tunnel_note_stream_opened();
    return true;
}

static bool rtun_send_open(uint32_t handle)
{
    uint8_t hdr[RTUN_ROUTING_HEADER_LEN] = {0};
    rtun_lock();
    struct rtun_slot *s = rtun_find_locked(handle);
    if (s) {
        memcpy(hdr, s->hdr, sizeof(hdr));
        memory_cleanse(s->hdr, sizeof(s->hdr));
    }
    rtun_unlock();
    bool ok = s && rtun_seal_send(handle, hdr, sizeof(hdr));
    memory_cleanse(hdr, sizeof(hdr));
    return ok;
}

static bool rtun_process_data_locked(struct rtun_slot *s,
    const struct mesh_stream_e2e_event *event, uint32_t *credit)
{
    *credit += RTUN_RECORD_OVERHEAD;
    if (s->ready)
        return !s->local_hangup &&
               mesh_receive_ring_append(&s->receive, event->bytes, event->length);
    *credit += (uint32_t)event->length;
    if (s->is_acceptor)
        return event->length == sizeof(s->hdr);
    if (event->length != sizeof(k_rtun_ack) || event->bytes[0] != k_rtun_ack)
        return false;
    s->ready = true;
    s->next_recheck_ms = platform_time_monotonic_ms() + RTUN_RECHECK_MS;
    return true;
}

static bool rtun_process_event(uint32_t handle, const struct mesh_stream_e2e_event *event,
                               uint32_t *credit)
{
    if (event->kind == MESH_STREAM_E2E_MORE)
        return true;
    if (event->kind == MESH_STREAM_E2E_REPLY) {
        *credit += MESH_STREAM_E2E_HELLO_SIZE;
        return mesh_relay_send(handle, event->bytes, event->length);
    }
    if (event->kind == MESH_STREAM_E2E_READY) {
        *credit += MESH_STREAM_E2E_HELLO_SIZE;
        return rtun_send_open(handle);
    }

    rtun_lock();
    struct rtun_slot *s = rtun_find_locked(handle);
    bool ok = s && !s->close_wanted && !s->remote_closed;
    bool accept_open = false;
    if (ok && event->kind == MESH_STREAM_E2E_DATA) {
        accept_open = s->is_acceptor && !s->ready;
        ok = rtun_process_data_locked(s, event, credit);
    }
    if (ok && event->kind == MESH_STREAM_E2E_FIN) {
        *credit += RTUN_RECORD_OVERHEAD;
        ok = s->ready;
        s->remote_fin = ok;
    }
    rtun_wake_locked();
    rtun_unlock();

    return ok && (!accept_open || rtun_finish_acceptor_open(handle, event->bytes));
}

static bool rtun_selector_callback(uint32_t handle, bool is_client)
{
    rtun_lock();
    struct rtun_slot *s = rtun_find_locked(handle);
    /* The demux replays the already credited selector as its own callback. */
    bool selector = s && !is_client && !s->demux_credited;
    if (selector)
        s->demux_credited = true;
    rtun_unlock();
    return selector;
}

static bool rtun_feed(uint32_t handle, const uint8_t *data, size_t len,
                      struct mesh_stream_e2e_event *event)
{
    rtun_lock();
    struct rtun_slot *s = rtun_find_locked(handle);
    bool ok = s && !s->close_wanted && !s->remote_closed &&
              mesh_stream_e2e_feed(&s->e2e, data, len, event);
    if (!ok && s)
        rtun_abort_locked(s);
    rtun_unlock();
    return ok;
}

static void rtun_on_data(const uint8_t peer_pubkey[32], uint32_t handle,
                         const uint8_t *data, size_t len, bool is_client,
                         void *ctx)
{
    (void)peer_pubkey;
    (void)ctx;
    if (!data || len == 0 || rtun_selector_callback(handle, is_client))
        return;
    if (!rtun_check_authority(handle, false)) {
        rtun_abort(handle);
        return;
    }

    uint32_t credit = 0;
    struct mesh_stream_e2e_event event;
    bool ok = true;
    while (len > 0 && ok) {
        ok = rtun_feed(handle, data, len, &event) &&
             rtun_process_event(handle, &event, &credit);
        if (ok) {
            data += event.consumed;
            len -= event.consumed;
        }
    }
    memory_cleanse(&event, sizeof(event));
    if (ok)
        mesh_relay_endpoint_grant_rx(handle, credit);
    else
        rtun_abort(handle);
}

static void rtun_on_close(const uint8_t peer_pubkey[32], uint32_t handle,
                          enum mesh_stream_refusal reason, bool is_client,
                          void *ctx)
{
    (void)peer_pubkey;
    (void)is_client;
    (void)ctx;
    rtun_lock();
    struct rtun_slot *s = rtun_find_locked(handle);
    if (s && !s->remote_closed) {
        s->remote_closed = true;
        s->drain_deadline_ms = platform_time_monotonic_ms() + RTUN_DRAIN_MS;
        bool graceful = reason == MESH_STREAM_OK ||
                        reason == MESH_STREAM_CLOSED_BY_SERVICE;
        if (!graceful || !mesh_stream_e2e_carrier_eof(&s->e2e))
            rtun_abort_locked(s);
        else
            mesh_stream_e2e_destroy(&s->e2e);
        rtun_wake_locked();
    }
    rtun_unlock();
}

static bool rtun_available(void)
{
    rtun_lock();
    bool running = g_rtun_running;
    rtun_unlock();
    return running;
}

static void rtun_cancel_outbound(uint32_t handle)
{
    rtun_lock();
    struct rtun_slot *s = rtun_find_locked(handle);
    if (s)
        rtun_slot_clear_locked(s);
    rtun_unlock();
    mesh_relay_endpoint_shutdown(handle);
}

static bool rtun_install_outbound(uint32_t handle, platform_socket_t sock,
                                  const uint8_t *prefix, size_t prefix_len,
                                  uint64_t listener_id)
{
    rtun_lock();
    struct rtun_slot *s = rtun_find_locked(handle);
    bool installed = g_rtun_running && s && !s->remote_closed && !s->close_wanted &&
                     zcl_set_socket_nonblocking(sock, true);
    if (installed) {
        s->sock = sock;
        s->opened = true;
        s->listener_id = listener_id;
        if (prefix_len > 0 && prefix) {
            memcpy(s->prefix, prefix, prefix_len);
            s->prefix_len = (uint32_t)prefix_len;
        }
        rtun_wake_locked();
    }
    rtun_unlock();
    return installed;
}

static bool rtun_prepare_outbound(struct rtun_setup *setup, const uint8_t target[32],
                                 uint8_t *initial)
{
    memcpy(initial, mesh_tunnel_relay_magic, sizeof(mesh_tunnel_relay_magic));
    uint8_t local[32];
    struct node_db *ndb = app_runtime_node_db();
#ifdef ZCL_TESTING
    if (g_rtun_test_initiate_db)
        ndb = g_rtun_test_initiate_db;
#endif
    return relay_local_pubkey(local) && mesh_tunnel_relay_start_session(setup, true, local, target,
                                                   ndb, initial + sizeof(mesh_tunnel_relay_magic));
}

static enum mesh_stream_refusal rtun_open(
    const uint8_t target_static[32], const uint8_t *header, size_t header_len,
    platform_socket_t sock, const uint8_t *prefix, size_t prefix_len,
    uint64_t listener_id, uint64_t *stream_id_out)
{
    if (stream_id_out)
        *stream_id_out = 0;
    if (!target_static || !header || header_len != RTUN_ROUTING_HEADER_LEN ||
        sock == PLATFORM_SOCKET_INVALID || prefix_len > 32u)
        return MESH_STREAM_REFUSED_MALFORMED;

    if (!rtun_available())
        return MESH_STREAM_REFUSED_UNAVAILABLE;

    struct rtun_setup setup = {0};
    uint8_t initial[MESH_RELAY_SERVICE_MAGIC_LEN + MESH_STREAM_E2E_HELLO_SIZE];
    if (!rtun_prepare_outbound(&setup, target_static, initial)) {
        mesh_stream_e2e_destroy(&setup.e2e);
        return MESH_STREAM_REFUSED_PEER_UNPAIRED;
    }
    uint32_t handle = 0;
    enum mesh_stream_refusal r =
        mesh_relay_open_service(target_static, mesh_tunnel_relay_magic, &handle);
    if (r != MESH_STREAM_OK) {
        mesh_stream_e2e_destroy(&setup.e2e);
        return r;
    }

    r = rtun_reserve(handle, &setup, false, header);
    if (r != MESH_STREAM_OK || !mesh_relay_send(handle, initial, sizeof(initial))) {
        rtun_cancel_outbound(handle);
        return r == MESH_STREAM_OK ? MESH_STREAM_REFUSED_UNAVAILABLE : r;
    }
    if (!rtun_install_outbound(handle, sock, prefix, prefix_len, listener_id)) {
        rtun_cancel_outbound(handle);
        return MESH_STREAM_REFUSED_UNAVAILABLE;
    }
    if (stream_id_out)
        *stream_id_out = handle;
    LOG_INFO(RTUN_TAG, "tunnel fell back to 1-hop relay handle %u",
             (unsigned)handle);
    return MESH_STREAM_OK;
}

enum mesh_stream_refusal mesh_tunnel_relay_open(
    const uint8_t target_static[32], const uint8_t *header, size_t header_len,
    platform_socket_t sock, const uint8_t *prefix, size_t prefix_len,
    uint64_t listener_id, uint64_t *stream_id_out)
{
    pthread_mutex_lock(&g_rtun_lifecycle);
    enum mesh_stream_refusal result = rtun_open(target_static, header, header_len,
                                                sock, prefix, prefix_len,
                                                listener_id, stream_id_out);
    pthread_mutex_unlock(&g_rtun_lifecycle);
    return result;
}

/* The socket worker stays outside the stream and VPN locks. */

static bool rtun_retry_later(void)
{
    int err = platform_socket_last_error();
    return platform_socket_error_would_block(err) ||
           platform_socket_error_interrupted(err);
}

static bool rtun_flush_buf(platform_socket_t sock, const uint8_t *buf,
                           uint32_t len, uint32_t *off_inout)
{
    while (*off_inout < len) {
        int n = platform_socket_send(sock, buf + *off_inout, len - *off_inout);
        if (n > 0) {
            *off_inout += (uint32_t)n;
            continue;
        }
        return n < 0 && rtun_retry_later();
    }
    return true;
}

static void rtun_on_tx_ready(uint32_t handle, bool is_client, void *ctx)
{
    (void)is_client;
    (void)ctx;
    rtun_lock();
    if (g_rtun_running && rtun_find_locked(handle))
        rtun_wake_locked();
    rtun_unlock();
}

static bool rtun_check_tx(uint32_t handle, void *ctx)
{
    (void)ctx;
    if (rtun_check_authority(handle, false))
        return true;
    rtun_abort(handle);
    return false;
}

static bool rtun_pending_locked(const struct rtun_slot *s)
{
    return s->prefix_off < s->prefix_len || s->receive.length;
}

static int64_t rtun_drain_remaining_locked(const struct rtun_slot *s)
{
    int64_t remaining = s->drain_deadline_ms - platform_time_monotonic_ms();
#ifdef ZCL_TESTING
    remaining -= g_rtun_test_drain_advance_ms;
#endif
    return remaining;
}

static bool rtun_finished_locked(const struct rtun_slot *s)
{
    if (s->remote_closed)
        return s->close_wanted || !s->opened || !rtun_pending_locked(s) ||
               rtun_drain_remaining_locked(s) <= 0;
    return s->close_wanted || (s->opened && !rtun_pending_locked(s) &&
                              s->local_eof && s->remote_fin);
}

static void rtun_try_reclaim(size_t index)
{
    platform_socket_t sock = PLATFORM_SOCKET_INVALID;
    uint32_t handle = 0;
    bool failed = false;
    rtun_lock();
    struct rtun_slot *s = &g_rtuns[index];
    if (g_rtun_running && s->used && rtun_finished_locked(s)) {
        if (s->close_wanted || s->remote_closed) {
            sock = s->sock;
            handle = s->handle;
            failed = s->close_wanted;
            rtun_slot_clear_locked(s);
        } else if (!s->close_submitted) {
            sock = s->sock;
            s->sock = PLATFORM_SOCKET_INVALID;
            handle = s->handle;
            s->close_submitted = true;
        }
    }
    rtun_unlock();
    rtun_sock_close(&sock);
    if (handle && failed)
        (void)mesh_relay_abort(handle);
    else if (handle)
        (void)mesh_relay_close(handle);
}

static void rtun_recheck_due(int64_t now)
{
    static _Atomic uint64_t seen_revision;
    uint64_t revision = atomic_load(&db_mesh_pairing_bandwidth_state()->revision);
    bool changed = atomic_exchange(&seen_revision, revision) != revision;
    for (size_t i = 0; i < MESH_TUNNEL_RELAY_MAX; i++) {
        rtun_lock();
        struct rtun_slot *s = &g_rtuns[i];
        uint32_t handle = g_rtun_running && s->ndb && !s->close_wanted ? s->handle : 0;
        bool due = now >= s->next_recheck_ms;
        bool timed_out = due && !s->ready;
        if (handle && due && !timed_out)
            s->next_recheck_ms = now + RTUN_RECHECK_MS;
        rtun_unlock();
        if (handle && (timed_out || ((changed || due) && !rtun_check_authority(handle, true))))
            rtun_abort(handle);
    }
}

static void mesh_tunnel_relay_reconcile_pairings(struct node_db *ndb,
                                                 const struct db_mesh_pairing *row)
{
    for (size_t i = 0; i < MESH_TUNNEL_RELAY_MAX; i++) {
        rtun_lock();
        const struct rtun_slot *s = &g_rtuns[i];
        uint32_t handle = g_rtun_running && s->used && s->ndb == ndb &&
            memcmp(s->origin_pub, row->peer_noise_pubkey, sizeof(s->origin_pub)) == 0
            ? s->handle : 0;
        rtun_unlock();
        /* Neither the model's connection mutex nor g_rtun_lock is held
         * across the committed read or the relay's immediate poll wake. */
        if (handle && !rtun_check_authority(handle, false))
            rtun_abort(handle);
    }
}

static bool rtun_watch_slot(size_t index, platform_socket_pollfd *watch)
{
    rtun_lock();
    const struct rtun_slot *s = &g_rtuns[index];
    if (!g_rtun_running || !s->used || !s->opened || !s->ready || rtun_finished_locked(s)) {
        rtun_unlock();
        return false;
    }
    uint32_t handle = s->handle;
    bool hung_up = s->local_hangup;
    bool can_read = !s->connecting && !s->local_eof && !s->remote_closed &&
                    s->prefix_off == s->prefix_len;
    bool writes = rtun_pending_locked(s);
#ifdef ZCL_TESTING
    writes &= !g_rtun_test_pause_writes;
#endif
    *watch = (platform_socket_pollfd){
        .fd = s->sock,
        .events = s->connecting || writes ? POLLOUT : 0,
    };
    rtun_unlock();

    /* Only the worker fills an opened slot's relay transmit queue. A
     * saturated queue rearms reads via on_tx_ready when the relay drains it. */
    if (can_read && mesh_relay_tx_room(handle) > RTUN_RECORD_OVERHEAD)
        watch->events |= POLLIN;
    return !hung_up || (watch->events & POLLIN) != 0;
}

static size_t rtun_read_room(uint32_t handle)
{
    size_t room = mesh_relay_tx_room(handle);
    size_t plain = room / MESH_STREAM_E2E_WIRE_MAX * MESH_STREAM_E2E_CHUNK;
    size_t remainder = room % MESH_STREAM_E2E_WIRE_MAX;
    if (remainder > RTUN_RECORD_OVERHEAD)
        plain += remainder - RTUN_RECORD_OVERHEAD;
    return plain < sizeof(g_rtun_read_buffer) ? plain : sizeof(g_rtun_read_buffer);
}

static bool rtun_send_payload(uint32_t handle, size_t len)
{
    for (size_t off = 0; off < len; ) {
        size_t count = len - off;
        if (count > MESH_STREAM_E2E_CHUNK)
            count = MESH_STREAM_E2E_CHUNK;
        if (!rtun_seal_send(handle, g_rtun_read_buffer + off, count))
            return false;
        off += count;
    }
    return true;
}

static void rtun_read_slot(platform_socket_t sock, uint32_t handle, bool hung_up)
{
    bool eof = false;
    bool failed = false;
    for (unsigned burst = 0; burst < RTUN_READ_BURST_MAX; burst++) {
        size_t want = rtun_read_room(handle);
        if (!want)
            break;
        int n = platform_socket_receive(sock, g_rtun_read_buffer, want);
        if (n <= 0) {
            eof = n == 0;
            failed = n < 0 && (hung_up || !rtun_retry_later());
            if (eof)
                failed = !rtun_seal_send(handle, NULL, 0);
            break;
        }
        failed = !rtun_send_payload(handle, (size_t)n);
        memory_cleanse(g_rtun_read_buffer, (size_t)n);
        if (failed)
            break;
    }
    rtun_lock();
    struct rtun_slot *s = rtun_find_locked(handle);
    if (s)
        s->local_eof |= eof;
#ifdef ZCL_TESTING
    if (eof && !failed) {
        g_rtun_test_fin_sent = true;
        zcl_cond_broadcast(&g_rtun_test_processed);
    }
#endif
    rtun_unlock();
    if (failed)
        rtun_abort(handle);
}

static uint32_t rtun_service_output_locked(struct rtun_slot *s, short events)
{
    if (events & (POLLERR | POLLNVAL)) {
        rtun_abort_locked(s);
        return 0;
    }
    if (events & POLLHUP) {
        s->local_hangup = true;
        memory_cleanse(s->prefix, sizeof(s->prefix));
        mesh_receive_ring_consume(&s->receive, s->receive.length);
        s->prefix_off = s->prefix_len;
        if (s->connecting)
            rtun_abort_locked(s);
        return 0;
    }
    if (!(events & POLLOUT))
        return 0;
    if (s->connecting) {
        int pending = 0;
        s->close_wanted |= platform_socket_pending_error(s->sock, &pending) != 0 ||
                           pending != 0;
        s->connecting = false;
    }
    return s->close_wanted ? 0 : rtun_flush_slot_locked(s);
}

static void rtun_service_slot(size_t index, short events)
{
    struct rtun_slot *s = &g_rtuns[index];
    rtun_lock();
    if (!g_rtun_running || rtun_finished_locked(s)) {
        rtun_unlock();
        rtun_try_reclaim(index);
        return;
    }
    uint32_t handle = s->handle;
    rtun_unlock();
    if (!rtun_check_authority(handle, false)) {
        rtun_abort(handle);
        rtun_try_reclaim(index);
        return;
    }
    rtun_lock();
    uint32_t consumed = rtun_service_output_locked(s, events);
    bool hung_up = s->local_hangup;
    bool read_ready = (events & (POLLIN | POLLHUP)) &&
                      !s->connecting && !s->close_wanted && !s->remote_closed &&
                      !s->local_eof;
    platform_socket_t sock = s->sock;
    rtun_unlock();
    mesh_relay_endpoint_grant_rx(handle, consumed);
    /* A graceful hangup can still have unread bytes. Once observed, the
     * descriptor is omitted while relay credit is exhausted so persistent
     * POLLHUP cannot spin the worker. The credit callback rearms the read. */
    if (read_ready)
        rtun_read_slot(sock, handle, hung_up);
    rtun_try_reclaim(index);
}

static void rtun_apply_remote_fin(size_t index)
{
    rtun_lock();
    struct rtun_slot *s = &g_rtuns[index];
    if (s->used && s->ready && s->remote_fin && !s->write_shutdown &&
        !s->connecting && !s->close_wanted && !rtun_pending_locked(s)) {
#ifdef _WIN32
        (void)shutdown(s->sock, SD_SEND);
#else
        (void)shutdown(s->sock, SHUT_WR);
#endif
        s->write_shutdown = true;
    }
    rtun_unlock();
}

static bool rtun_consume_wake(short events)
{
    if (events & RTUN_POLL_TERMINAL)
        return false;
    if ((events & POLLIN) == 0)
        return true;
    uint8_t byte;
    rtun_lock();
    int n = platform_socket_receive(g_rtun_wake[0], &byte, 1);
    if (n == 1)
        g_rtun_wake_pending = false;
    bool ok = n == 1 || (n < 0 && rtun_retry_later());
    rtun_unlock();
    return ok;
}

enum rtun_poll_result {
    RTUN_POLL_FAILED,
    RTUN_POLL_INTERRUPTED,
    RTUN_POLL_SERVICED,
};

static int rtun_drain_timeout(int timeout_ms)
{
    rtun_lock();
    for (size_t i = 0; i < MESH_TUNNEL_RELAY_MAX; i++) {
        const struct rtun_slot *s = &g_rtuns[i];
        if (!s->used || !s->remote_closed)
            continue;
        int64_t remaining = rtun_drain_remaining_locked(s);
        if (remaining < 0)
            remaining = 0;
        if (timeout_ms < 0 || remaining < timeout_ms)
            timeout_ms = (int)remaining;
    }
    rtun_unlock();
    return timeout_ms;
}

static enum rtun_poll_result rtun_poll_once(int timeout_ms)
{
    platform_socket_pollfd watches[1 + MESH_TUNNEL_RELAY_MAX] = {
        { .fd = g_rtun_wake[0], .events = POLLIN },
    };
    size_t slots[1 + MESH_TUNNEL_RELAY_MAX];
    size_t count = 1;
    for (size_t i = 0; i < MESH_TUNNEL_RELAY_MAX; i++) {
        rtun_apply_remote_fin(i);
        rtun_try_reclaim(i);
        if (rtun_watch_slot(i, &watches[count]))
            slots[count++] = i;
    }

    /* Slot sockets stay owned by this worker for the whole snapshot.
     * Producers only modify queues and signal the wake socket. */
#ifdef ZCL_TESTING
    rtun_lock();
    if (!g_rtun_test_poll_armed) {
        g_rtun_test_poll_armed = true;
        zcl_cond_broadcast(&g_rtun_test_processed);
    }
    rtun_unlock();
#endif
    int ready = platform_socket_poll(watches, count, rtun_drain_timeout(timeout_ms));
    if (ready < 0) {
        int error = platform_socket_last_error();
        if (platform_socket_error_interrupted(error))
            return RTUN_POLL_INTERRUPTED;
        LOG_ERROR(RTUN_TAG, "relay socket poll failed: %d", error);
        return RTUN_POLL_FAILED;
    }
    if (!rtun_consume_wake(watches[0].revents))
        return RTUN_POLL_FAILED;
    for (size_t i = 1; i < count; i++)
        if (watches[i].revents)
            rtun_service_slot(slots[i], watches[i].revents);
    return RTUN_POLL_SERVICED;
}

static void *rtun_worker(void *unused)
{
    (void)unused;
    while (rtun_available()) {
        int timeout_ms = -1;
#ifdef ZCL_TESTING
        rtun_lock();
        uint64_t requested = g_rtun_test_requested;
        bool drain = requested != g_rtun_test_completed;
        rtun_unlock();
        /* Snapshot and service ready sockets after observing the request.
         * A wake from the blocking poll alone cannot complete it. */
        if (drain)
            timeout_ms = 0;
#endif
        enum rtun_poll_result result = rtun_poll_once(timeout_ms);
        if (result == RTUN_POLL_FAILED)
            break;
#ifdef ZCL_TESTING
        if (drain && result == RTUN_POLL_SERVICED) {
            rtun_lock();
            g_rtun_test_completed = requested;
            zcl_cond_broadcast(&g_rtun_test_processed);
            rtun_unlock();
        }
#endif
    }
    rtun_lock();
    g_rtun_running = false;
#ifdef ZCL_TESTING
    zcl_cond_broadcast(&g_rtun_test_processed);
#endif
    rtun_unlock();
    rtun_release_slots();
    return NULL;
}

void mesh_tunnel_relay_step(void)
{
    rtun_recheck_due(platform_time_monotonic_ms());

#ifdef ZCL_TESTING
    /* The fixed-round VPN fixture synchronously drains ready sockets through
     * the worker, which retains ownership of the sockets throughout. */
    rtun_lock();
    if (g_rtun_test_sync && g_rtun_running) {
        uint64_t requested = ++g_rtun_test_requested;
        rtun_wake_locked();
        while (g_rtun_running && g_rtun_test_completed < requested)
            zcl_cond_wait(&g_rtun_test_processed, &g_rtun_lock);
    }
    rtun_unlock();
#endif
}

static const struct mesh_relay_hooks k_rtun_hooks = {
    .on_deliver = rtun_on_deliver,
    .on_data = rtun_on_data,
    .on_tx_ready = rtun_on_tx_ready,
    .check_tx = rtun_check_tx,
    .on_close = rtun_on_close,
    .defer_rx_credit = true,
    .on_receive_capacity = rtun_receive_capacity,
};

#if !defined(__linux__)
static bool rtun_prepare_wake_socket(platform_socket_t sock)
{
#if defined(_WIN32)
    if (!platform_socket_set_no_delay(sock, true))
        return false;
#else
    if (fcntl(sock, F_SETFD, FD_CLOEXEC) != 0)
        return false;
#endif
    return platform_socket_set_nonblocking(sock, true);
}
#endif

static bool rtun_open_wake_pair(void)
{
#if defined(__linux__)
    return socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK,
                      0, g_rtun_wake) == 0;
#else
    return platform_socket_pair(g_rtun_wake) &&
           rtun_prepare_wake_socket(g_rtun_wake[0]) &&
           rtun_prepare_wake_socket(g_rtun_wake[1]);
#endif
}

static void rtun_start(void)
{
    rtun_lock();
    if (!rtun_open_wake_pair()) {
        LOG_ERROR(RTUN_TAG, "relay wake socketpair setup failed: %d",
                  platform_socket_last_error());
        goto fail;
    }
    // supervisor-ok:readiness-worker stopped by its lifecycle owner
    // thread-supervision-ok:relay readiness worker woken and joined by mesh_tunnel_relay_shutdown
    int rc = thread_registry_spawn("zcl_mesh_rtun", rtun_worker, NULL,
                                   &g_rtun_thread);
    if (rc != 0) {
        LOG_ERROR(RTUN_TAG, "relay readiness worker start failed: %d", rc);
        goto fail;
    }
    g_rtun_started = true;
    g_rtun_running = true;
#ifdef ZCL_TESTING
    g_rtun_test_poll_armed = false;
    g_rtun_test_fin_sent = false;
#endif
    rtun_unlock();
    return;
fail:
    rtun_sock_close(&g_rtun_wake[0]);
    rtun_sock_close(&g_rtun_wake[1]);
    rtun_unlock();
}

void mesh_tunnel_relay_wire(struct boot_svc_ctx *svc)
{
    (void)svc;
    pthread_mutex_lock(&g_rtun_lifecycle);
    if (!g_rtun_started) {
        if (mesh_relay_register_service(mesh_tunnel_relay_magic, &k_rtun_hooks)) {
            mesh_pairing_register_change_hook(mesh_tunnel_relay_reconcile_pairings);
            rtun_start();
            if (!g_rtun_started) {
                mesh_pairing_register_change_hook(NULL);
                mesh_relay_unregister_service(mesh_tunnel_relay_magic);
            }
        } else {
            LOG_ERROR(RTUN_TAG, "relay tunnel service registration failed");
        }
    }
    pthread_mutex_unlock(&g_rtun_lifecycle);
}

static void rtun_release_slots(void)
{
    for (size_t i = 0; i < MESH_TUNNEL_RELAY_MAX; i++) {
        rtun_lock();
        struct rtun_slot *s = &g_rtuns[i];
        uint32_t handle = s->used ? s->handle : 0;
        rtun_unlock();
        if (handle)
            mesh_relay_endpoint_shutdown(handle);
        rtun_lock();
        if (s->used)
            rtun_sock_close(&s->sock);
        rtun_slot_clear_locked(s);
        rtun_unlock();
    }
}

static bool rtun_stop(void)
{
    if (!g_rtun_started)
        return true;

    rtun_lock();
    g_rtun_running = false;
    rtun_wake_locked();
#ifdef ZCL_TESTING
    g_rtun_test_sync = false;
    g_rtun_test_pause_writes = false;
    g_rtun_test_drain_advance_ms = 0;
    zcl_cond_broadcast(&g_rtun_test_processed);
#endif
    rtun_unlock();

    int rc = pthread_join(g_rtun_thread, NULL);
    if (rc != 0) {
        LOG_ERROR(RTUN_TAG, "relay readiness worker join failed: %d", rc);
        return false;
    }
    rtun_lock();
    rtun_sock_close(&g_rtun_wake[0]);
    rtun_sock_close(&g_rtun_wake[1]);
    g_rtun_wake_pending = false;
    rtun_unlock();
    g_rtun_started = false;
    return true;
}

void mesh_tunnel_relay_shutdown(void)
{
    pthread_mutex_lock(&g_rtun_lifecycle);
    mesh_pairing_register_change_hook(NULL);
    if (rtun_stop())
        mesh_relay_unregister_service(mesh_tunnel_relay_magic);
    pthread_mutex_unlock(&g_rtun_lifecycle);
}

#ifdef ZCL_TESTING
bool mesh_tunnel_relay_test_stopped(void);
bool mesh_tunnel_relay_test_wait_for_poll(void);
void mesh_tunnel_relay_test_pause_writes(bool pause);
void mesh_tunnel_relay_test_advance_drain(int64_t elapsed_ms);

void mesh_tunnel_relay_test_pause_writes(bool pause)
{
    rtun_lock();
    g_rtun_test_pause_writes = pause;
    rtun_wake_locked();
    rtun_unlock();
}

void mesh_tunnel_relay_test_advance_drain(int64_t elapsed_ms)
{
    rtun_lock();
    g_rtun_test_drain_advance_ms = elapsed_ms;
    rtun_wake_locked();
    rtun_unlock();
}

bool mesh_tunnel_relay_test_wait_for_poll(void)
{
    rtun_lock();
    while (g_rtun_running && !g_rtun_test_poll_armed)
        zcl_cond_wait(&g_rtun_test_processed, &g_rtun_lock);
    bool armed = g_rtun_running && g_rtun_test_poll_armed;
    rtun_unlock();
    return armed;
}

bool mesh_tunnel_relay_test_wait_for_fin(void)
{
    rtun_lock();
    while (g_rtun_running && !g_rtun_test_fin_sent)
        zcl_cond_wait(&g_rtun_test_processed, &g_rtun_lock);
    bool sent = g_rtun_test_fin_sent;
    rtun_unlock();
    return sent;
}

bool mesh_tunnel_relay_test_stopped(void)
{
    const uint8_t origin[32] = {1};
    if (rtun_on_deliver(origin, NULL, 1, NULL))
        return false;
    pthread_mutex_lock(&g_rtun_lifecycle);
    rtun_lock();
    bool clean = !g_rtun_started && !g_rtun_running && !g_rtun_wake_pending &&
                 g_rtun_wake[0] == PLATFORM_SOCKET_INVALID &&
                 g_rtun_wake[1] == PLATFORM_SOCKET_INVALID;
    for (size_t i = 0; i < MESH_TUNNEL_RELAY_MAX; i++)
        clean = clean && !g_rtuns[i].used &&
                g_rtuns[i].sock == PLATFORM_SOCKET_INVALID;
    rtun_unlock();
    pthread_mutex_unlock(&g_rtun_lifecycle);
    return clean;
}

void mesh_tunnel_relay_test_bind(struct boot_svc_ctx *svc)
{
    mesh_tunnel_relay_wire(svc);
    rtun_lock();
    g_rtun_test_sync = true;
    rtun_unlock();
}

void mesh_tunnel_relay_test_reset(void)
{
    mesh_tunnel_relay_shutdown();
    g_rtun_test_initiate_db = NULL;
    g_rtun_test_accept_db = NULL;
}

void mesh_tunnel_relay_test_authorities(struct node_db *initiator, struct node_db *acceptor,
                                      const uint8_t acceptor_pub[32])
{
    g_rtun_test_initiate_db = initiator;
    g_rtun_test_accept_db = acceptor;
    memcpy(g_rtun_test_accept_pub, acceptor_pub, sizeof(g_rtun_test_accept_pub));
}

static bool rtun_test_material_wiped(const struct rtun_slot *s)
{
    return !zcl_bytes_any_set((const uint8_t *)&s->e2e, sizeof(s->e2e)) &&
           !zcl_bytes_any_set(s->hdr, sizeof(s->hdr)) &&
           !zcl_bytes_any_set(s->prefix, sizeof(s->prefix)) &&
           !s->receive.data && !s->receive.lease.active &&
           !zcl_bytes_any_set(s->credential_hash, sizeof(s->credential_hash));
}

bool mesh_tunnel_relay_test_pairing_wiped(const struct node_db *ndb)
{
    bool wiped = true;
    rtun_lock();
    for (size_t i = 0; i < MESH_TUNNEL_RELAY_MAX; i++) {
        const struct rtun_slot *s = &g_rtuns[i];
        if ((!ndb || s->ndb == ndb) && !rtun_test_material_wiped(s))
            wiped = false;
    }
    rtun_unlock();
    return wiped;
}

bool mesh_tunnel_relay_test_wiped(void)
{
    return mesh_tunnel_relay_test_pairing_wiped(NULL);
}

#endif
