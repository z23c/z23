/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * SPDX-License-Identifier: Apache-2.0
 * purpose: Automatic 1-hop "rel" NAT-traversal fallback for Mesh VPN SOCKS5
 * and TCP tunnels (Direct -> Tor -> 1-hop Relay). Carries the existing 8-byte
 * "ZTUN" preface in-band on the authenticated "rel" byte stream so zero wire
 * changes are needed on the relay splice.
 *
 * LOCK ORDER: g_vpn_lock -> g_stream_lock -> (g_tun_lock | g_relay_lock | g_rtun_lock).
 * g_rtun_lock is strictly disjoint from g_tun_lock and g_relay_lock: never
 * call mesh_relay_*(), mesh_tunnel_*(), db_*(), or net_mgr helpers while
 * holding g_rtun_lock.
 */

// one-result-type-ok:closed-security-verdict — tunnel relay verdicts mirror
// mesh_tunnel and mesh_stream closed status enums.

#include "mesh_tunnel_internal.h"
#include "boot_mesh_status_internal.h"
#include "config/boot_internal.h"
#include "config/mesh_relay.h"
#include "config/runtime.h"

#include "base/cleanse.h"
#include "models/mesh_pairing.h"
#include "net/msgprocessor.h"
#include "net/net.h"
#include "net/noise_transport.h"
#include "platform/socket_compat.h"
#include "platform/time_compat.h"
#include "services/mesh_overlay_addr.h"
#include "util/log_macros.h"
#include "util/sync.h"

#include <stdatomic.h>
#include <stdio.h>
#include <string.h>

#define RTUN_TAG "net.mesh_tunnel_relay"
#define MESH_TUNNEL_RELAY_MAX 16u
#define RTUN_RECHECK_SEC 30
#define RTUN_READ_CHUNK 4096u

struct rtun_slot {
    bool used;
    bool is_acceptor;
    bool opened;
    bool connecting;
    bool local_eof;
    bool remote_closed;
    bool close_wanted;
    uint32_t handle;
    platform_socket_t sock;
    uint64_t listener_id;
    uint8_t origin_pub[32];
    char peer_id[65];
    uint16_t target_port;
    int64_t next_recheck_unix;
    uint8_t hdr[8];
    size_t hdr_got;
    uint8_t prefix[32];
    uint32_t prefix_len;
    uint32_t prefix_off;
    uint8_t pending[MESH_TUNNEL_WINDOW];
    uint32_t pending_len;
    uint32_t pending_off;
};

static struct rtun_slot g_rtuns[MESH_TUNNEL_RELAY_MAX];
static struct boot_svc_ctx *g_rtun_svc;
static zcl_mutex_t g_rtun_lock;
static _Atomic int g_rtun_lock_state;

static void rtun_lock(void)
{
    if (atomic_load_explicit(&g_rtun_lock_state, memory_order_acquire) != 2) {
        int expected = 0;
        if (atomic_compare_exchange_strong_explicit(
                &g_rtun_lock_state, &expected, 1, memory_order_acq_rel,
                memory_order_acquire)) {
            zcl_mutex_init(&g_rtun_lock);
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
    memory_cleanse(s->prefix, sizeof(s->prefix));
    memory_cleanse(s->pending, sizeof(s->pending));
    memset(s, 0, sizeof(*s));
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

static bool rtun_append_pending_locked(struct rtun_slot *s, const uint8_t *data,
                                       size_t len)
{
    if (len == 0)
        return true;
    if (s->pending_off > 0 && s->pending_off == s->pending_len) {
        s->pending_off = 0;
        s->pending_len = 0;
    } else if (s->pending_off > 0) {
        uint32_t rem = s->pending_len - s->pending_off;
        memmove(s->pending, s->pending + s->pending_off, rem);
        s->pending_off = 0;
        s->pending_len = rem;
    }
    if (len > sizeof(s->pending) - s->pending_len) {
        s->close_wanted = true;
        return false;
    }
    memcpy(s->pending + s->pending_len, data, len);
    s->pending_len += (uint32_t)len;
    return true;
}

/* ── Inbound relay hooks (invoked under g_stream_lock, g_relay_lock free) ─ */

static bool rtun_on_deliver(const uint8_t origin_pubkey[32],
                            const uint8_t relay_pubkey[32],
                            uint32_t handle, void *ctx)
{
    (void)relay_pubkey;
    (void)ctx;
    if (!origin_pubkey || handle == 0)
        return false;
    rtun_lock();
    struct rtun_slot *s = rtun_alloc_locked();
    if (!s) {
        rtun_unlock();
        return false;
    }
    s->is_acceptor = true;
    s->handle = handle;
    memcpy(s->origin_pub, origin_pubkey, 32);
    rtun_unlock();
    return true;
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

static void rtun_finish_acceptor_open(uint32_t handle,
                                      const uint8_t origin_pub[32],
                                      const uint8_t hdr[8],
                                      const uint8_t *tail, size_t tail_len)
{
    uint16_t port = 0;
    char peer_id[65];
    memset(peer_id, 0, sizeof(peer_id));
    bool ok = mesh_tunnel_decode_open_hdr(hdr, 8, &port) &&
              mesh_tunnel_admit_inbound(origin_pub, port, peer_id) ==
                  MESH_TUNNEL_OK;
    bool connecting = false;
    platform_socket_t sock = ok ? rtun_dial_loopback(port, &connecting)
                                : PLATFORM_SOCKET_INVALID;
    if (sock == PLATFORM_SOCKET_INVALID) {
        rtun_lock();
        struct rtun_slot *s = rtun_find_locked(handle);
        if (s)
            rtun_slot_clear_locked(s);
        rtun_unlock();
        (void)mesh_relay_close(handle);
        return;
    }
    int64_t now = (int64_t)platform_time_wall_time_t();
    bool drop = false;
    rtun_lock();
    struct rtun_slot *s = rtun_find_locked(handle);
    if (!s || s->opened) {
        drop = true;
    } else {
        s->sock = sock;
        s->connecting = connecting;
        s->opened = true;
        snprintf(s->peer_id, sizeof(s->peer_id), "%s", peer_id);
        s->target_port = port;
        s->next_recheck_unix = now + RTUN_RECHECK_SEC;
        (void)rtun_append_pending_locked(s, tail, tail_len);
    }
    rtun_unlock();
    if (drop) {
        rtun_sock_close(&sock);
        (void)mesh_relay_close(handle);
        return;
    }
    mesh_tunnel_note_stream_opened();
    LOG_INFO(RTUN_TAG, "relayed tunnel accepted: handle %u to loopback port %u",
             (unsigned)handle, (unsigned)port);
}

static void rtun_on_data(const uint8_t peer_pubkey[32], uint32_t handle,
                         const uint8_t *data, size_t len, bool is_client,
                         void *ctx)
{
    (void)peer_pubkey;
    (void)ctx;
    if (!data || len == 0)
        return;
    bool need_open = false;
    uint8_t origin_pub[32];
    uint8_t hdr[8];
    const uint8_t *tail = NULL;
    size_t tail_len = 0;

    rtun_lock();
    struct rtun_slot *s = rtun_find_locked(handle);
    if (!s) {
        rtun_unlock();
        return;
    }
    if (!is_client && !s->opened) {
        size_t need = 8u - s->hdr_got;
        size_t take = len < need ? len : need;
        memcpy(s->hdr + s->hdr_got, data, take);
        s->hdr_got += take;
        if (s->hdr_got == 8u) {
            need_open = true;
            memcpy(origin_pub, s->origin_pub, 32);
            memcpy(hdr, s->hdr, 8);
            tail = data + take;
            tail_len = len - take;
        }
        rtun_unlock();
        if (need_open)
            rtun_finish_acceptor_open(handle, origin_pub, hdr, tail, tail_len);
        return;
    }
    (void)rtun_append_pending_locked(s, data, len);
    rtun_unlock();
}

static void rtun_on_close(const uint8_t peer_pubkey[32], uint32_t handle,
                          enum mesh_stream_refusal reason, bool is_client,
                          void *ctx)
{
    (void)peer_pubkey;
    (void)reason;
    (void)is_client;
    (void)ctx;
    rtun_lock();
    struct rtun_slot *s = rtun_find_locked(handle);
    if (s)
        s->remote_closed = true;
    rtun_unlock();
}

/* ── Outbound fallback: select any live paired relay peer R ────────────── */

static bool rtun_pick_relay_peer(const uint8_t target_static[32],
                                 uint8_t relay_out[32])
{
    memset(relay_out, 0, 32);
    struct boot_svc_ctx *svc = g_rtun_svc;
    if (!svc || !svc->msg_processor || !svc->msg_processor->net_mgr)
        return false;
    struct node_db *ndb = app_runtime_node_db();
    if (!ndb || !ndb->open)
        return false;
    struct db_mesh_pairing rows[MESH_OVERLAY_TABLE_MAX];
    int count = db_mesh_pairing_list(ndb, rows, MESH_OVERLAY_TABLE_MAX);
    int64_t now = (int64_t)platform_time_wall_time_t();
    const uint8_t *local_pub = svc->msg_processor->net_mgr->identity_pub;
    for (int i = 0; i < count; i++) {
        if (!mesh_pairing_allows(&rows[i], MESH_PAIRING_CAP_TUNNEL, now))
            continue;
        if (memcmp(rows[i].peer_noise_pubkey, target_static, 32) == 0 ||
            memcmp(rows[i].peer_noise_pubkey, local_pub, 32) == 0)
            continue;
        struct noise_transport_snapshot snap;
        bool direct = false;
        if (!boot_mesh_select_preferred_session(
                svc->msg_processor->net_mgr, rows[i].peer_noise_pubkey,
                &snap, &direct))
            continue;
        memcpy(relay_out, rows[i].peer_noise_pubkey, 32);
        return true;
    }
    return false;
}

enum mesh_stream_refusal mesh_tunnel_relay_open(
    const uint8_t target_static[32], const uint8_t *header, size_t header_len,
    platform_socket_t sock, const uint8_t *prefix, size_t prefix_len,
    uint64_t listener_id, uint64_t *stream_id_out)
{
    if (stream_id_out)
        *stream_id_out = 0;
    if (!target_static || !header || header_len != 8u ||
        sock == PLATFORM_SOCKET_INVALID || prefix_len > 32u)
        return MESH_STREAM_REFUSED_MALFORMED;
    uint8_t relay_pub[32];
    if (!rtun_pick_relay_peer(target_static, relay_pub))
        return MESH_STREAM_REFUSED_PEER_NOT_CONNECTED;

    uint32_t handle = 0;
    enum mesh_stream_refusal r =
        mesh_relay_open_via(relay_pub, target_static, &handle);
    if (r != MESH_STREAM_OK)
        return r;

    rtun_lock();
    struct rtun_slot *s = rtun_alloc_locked();
    if (!s) {
        rtun_unlock();
        (void)mesh_relay_close(handle);
        return MESH_STREAM_REFUSED_CAP;
    }
    s->handle = handle;
    s->opened = true;
    s->sock = sock;
    s->listener_id = listener_id;
    if (prefix_len > 0 && prefix) {
        memcpy(s->prefix, prefix, prefix_len);
        s->prefix_len = (uint32_t)prefix_len;
    }
    rtun_unlock();

    if (!mesh_relay_send(handle, header, header_len)) {
        rtun_lock();
        struct rtun_slot *cur = rtun_find_locked(handle);
        if (cur)
            rtun_slot_clear_locked(cur);
        rtun_unlock();
        (void)mesh_relay_close(handle);
        return MESH_STREAM_REFUSED_UNAVAILABLE;
    }
    if (stream_id_out)
        *stream_id_out = handle;
    LOG_INFO(RTUN_TAG, "tunnel fell back to 1-hop relay handle %u",
             (unsigned)handle);
    return MESH_STREAM_OK;
}

/* ── Bidirectional pump step (outside g_stream_lock and g_vpn_lock) ─────── */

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
        int n = platform_socket_send_nonblocking(sock, buf + *off_inout,
                                                 len - *off_inout);
        if (n > 0) {
            *off_inout += (uint32_t)n;
            continue;
        }
        return rtun_retry_later();
    }
    return true;
}

static bool rtun_step_connect(uint32_t handle, platform_socket_t sock,
                              bool *done_out)
{
    *done_out = false;
    if (platform_socket_wait_writable(sock, 0) <= 0)
        return true;
    int pending = 0;
    bool dial_ok = platform_socket_pending_error(sock, &pending) == 0 &&
                   pending == 0;
    rtun_lock();
    struct rtun_slot *s = rtun_find_locked(handle);
    if (s) {
        if (dial_ok)
            s->connecting = false;
        else
            s->close_wanted = true;
    }
    rtun_unlock();
    *done_out = dial_ok;
    return dial_ok;
}

static platform_socket_t rtun_step_flush(uint32_t handle)
{
    platform_socket_t rd_sock = PLATFORM_SOCKET_INVALID;
    rtun_lock();
    struct rtun_slot *s = rtun_find_locked(handle);
    if (s && !s->close_wanted && s->sock != PLATFORM_SOCKET_INVALID) {
        bool pfx_ok = rtun_flush_buf(s->sock, s->prefix, s->prefix_len,
                                     &s->prefix_off);
        bool pend_ok = !pfx_ok || s->prefix_off < s->prefix_len ||
                       rtun_flush_buf(s->sock, s->pending, s->pending_len,
                                      &s->pending_off);
        if (!pfx_ok || !pend_ok) {
            s->close_wanted = true;
        } else if (s->pending_off == s->pending_len) {
            s->pending_off = 0;
            s->pending_len = 0;
        }
        if (!s->close_wanted && !s->local_eof && s->prefix_off == s->prefix_len)
            rd_sock = s->sock;
    }
    rtun_unlock();
    return rd_sock;
}

static void rtun_step_read(uint32_t handle, platform_socket_t rd_sock)
{
    if (rd_sock == PLATFORM_SOCKET_INVALID)
        return;
    size_t room = mesh_relay_tx_room(handle);
    if (room == 0)
        return;
    uint8_t buf[RTUN_READ_CHUNK];
    size_t want = room < sizeof(buf) ? room : sizeof(buf);
    int n = platform_socket_receive_nonblocking(rd_sock, buf, want);
    if (n > 0) {
        if (!mesh_relay_send(handle, buf, (size_t)n)) {
            rtun_lock();
            struct rtun_slot *s = rtun_find_locked(handle);
            if (s)
                s->close_wanted = true;
            rtun_unlock();
        }
        return;
    }
    if (n == 0 || !rtun_retry_later()) {
        rtun_lock();
        struct rtun_slot *s = rtun_find_locked(handle);
        if (s) {
            if (n == 0)
                s->local_eof = true;
            else
                s->close_wanted = true;
        }
        rtun_unlock();
    }
}

static void rtun_step_io(uint32_t handle)
{
    rtun_step_read(handle, rtun_step_flush(handle));
}

static void rtun_try_reclaim(uint32_t handle)
{
    platform_socket_t drop_sock = PLATFORM_SOCKET_INVALID;
    bool do_close = false;
    rtun_lock();
    struct rtun_slot *s = rtun_find_locked(handle);
    if (s) {
        bool drained = s->prefix_off == s->prefix_len &&
                       s->pending_off == s->pending_len;
        bool eof_done = s->is_acceptor && s->local_eof && drained;
        if (s->close_wanted || eof_done || (s->remote_closed && drained)) {
            drop_sock = s->sock;
            rtun_slot_clear_locked(s);
            do_close = true;
        }
    }
    rtun_unlock();
    if (drop_sock != PLATFORM_SOCKET_INVALID)
        rtun_sock_close(&drop_sock);
    if (do_close)
        (void)mesh_relay_close(handle);
}

static void rtun_step_one(size_t idx)
{
    platform_socket_t sock = PLATFORM_SOCKET_INVALID;
    uint32_t handle = 0;
    bool connecting = false;
    bool opened = false;
    bool need_recheck = false;
    uint8_t origin_pub[32];
    char peer_id[65];
    uint16_t port = 0;
    int64_t now = (int64_t)platform_time_wall_time_t();

    rtun_lock();
    struct rtun_slot *s = &g_rtuns[idx];
    if (!s->used) {
        rtun_unlock();
        return;
    }
    handle = s->handle;
    sock = s->sock;
    connecting = s->connecting;
    opened = s->opened;
    if (s->is_acceptor && opened && now >= s->next_recheck_unix) {
        need_recheck = true;
        memcpy(origin_pub, s->origin_pub, 32);
        snprintf(peer_id, sizeof(peer_id), "%s", s->peer_id);
        port = s->target_port;
        s->next_recheck_unix = now + RTUN_RECHECK_SEC;
    }
    if (!opened && s->remote_closed) {
        rtun_slot_clear_locked(s);
        rtun_unlock();
        return;
    }
    rtun_unlock();

    if (!opened || sock == PLATFORM_SOCKET_INVALID)
        return;
    if (need_recheck && !mesh_tunnel_recheck_inbound(origin_pub, peer_id, port)) {
        rtun_lock();
        s = rtun_find_locked(handle);
        if (s)
            s->close_wanted = true;
        rtun_unlock();
    }
    if (connecting) {
        bool ready = false;
        if (rtun_step_connect(handle, sock, &ready) && !ready)
            return;
    }
    rtun_step_io(handle);
    rtun_try_reclaim(handle);
}

void mesh_tunnel_relay_step(void)
{
    for (size_t i = 0; i < MESH_TUNNEL_RELAY_MAX; i++)
        rtun_step_one(i);
}

void mesh_tunnel_relay_wire(struct boot_svc_ctx *svc)
{
    rtun_lock();
    g_rtun_svc = svc;
    for (size_t i = 0; i < MESH_TUNNEL_RELAY_MAX; i++)
        rtun_slot_clear_locked(&g_rtuns[i]);
    rtun_unlock();
    const struct mesh_relay_hooks hooks = {
        .on_deliver = rtun_on_deliver,
        .on_data = rtun_on_data,
        .on_close = rtun_on_close,
        .ctx = NULL,
    };
    mesh_relay_set_hooks(&hooks);
}

void mesh_tunnel_relay_shutdown(void)
{
    mesh_relay_set_hooks(NULL);
    platform_socket_t to_close[MESH_TUNNEL_RELAY_MAX];
    size_t n = 0;
    rtun_lock();
    g_rtun_svc = NULL;
    for (size_t i = 0; i < MESH_TUNNEL_RELAY_MAX; i++) {
        if (g_rtuns[i].used && g_rtuns[i].sock != PLATFORM_SOCKET_INVALID)
            to_close[n++] = g_rtuns[i].sock;
        rtun_slot_clear_locked(&g_rtuns[i]);
    }
    rtun_unlock();
    for (size_t i = 0; i < n; i++)
        rtun_sock_close(&to_close[i]);
}

#ifdef ZCL_TESTING
void mesh_tunnel_relay_test_bind(struct boot_svc_ctx *svc)
{
    mesh_tunnel_relay_wire(svc);
}

void mesh_tunnel_relay_test_reset(void)
{
    mesh_tunnel_relay_shutdown();
}
#endif
