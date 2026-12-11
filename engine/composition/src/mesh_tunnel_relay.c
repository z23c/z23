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
#include "config/mesh_relay.h"

#include "base/cleanse.h"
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
#define RTUN_READ_CHUNK MESH_RELAY_DATA_MAX
#define RTUN_READ_BURST_MAX 8u
#define RTUN_POLL_TERMINAL (POLLERR | POLLHUP | POLLNVAL)

static_assert(MESH_TUNNEL_WINDOW >= MESH_RELAY_WINDOW,
              "relay receive window must fit in the tunnel pending buffer");

struct rtun_slot {
    bool used;
    bool is_acceptor;
    bool opened;
    bool connecting;
    bool local_eof;
    bool local_hangup;
    bool remote_closed;
    bool close_wanted;
    uint32_t handle;
    platform_socket_t sock;
    uint64_t listener_id;
    uint8_t origin_pub[32];
    char peer_id[65];
    uint16_t target_port;
    int64_t next_recheck_ms;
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
static _Atomic int64_t g_rtun_recheck_due_ms;

#ifdef ZCL_TESTING
static zcl_cond_t g_rtun_test_processed;
static bool g_rtun_test_sync;
static bool g_rtun_test_poll_armed;
static uint64_t g_rtun_test_requested;
static uint64_t g_rtun_test_completed;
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

static bool rtun_retry_later(void);
static bool rtun_flush_buf(platform_socket_t sock, const uint8_t *buf,
                           uint32_t len, uint32_t *off_inout);

static uint32_t rtun_flush_slot_locked(struct rtun_slot *s)
{
    if (!s || !s->opened || s->connecting || s->close_wanted ||
        s->sock == PLATFORM_SOCKET_INVALID)
        return 0;
    uint32_t prior_off = s->pending_off;
    bool pfx_ok =
        rtun_flush_buf(s->sock, s->prefix, s->prefix_len, &s->prefix_off);
    bool pend_ok = !pfx_ok || s->prefix_off < s->prefix_len ||
                   rtun_flush_buf(s->sock, s->pending, s->pending_len,
                                  &s->pending_off);
    uint32_t written = s->pending_off - prior_off;
    if (!pfx_ok || !pend_ok) {
        s->close_wanted = true;
    } else if (s->pending_off == s->pending_len) {
        s->pending_off = 0;
        s->pending_len = 0;
    }
    return written;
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
    struct rtun_slot *s = g_rtun_running ? rtun_alloc_locked() : NULL;
    if (!s) {
        rtun_unlock();
        return false;
    }
    s->is_acceptor = true;
    s->handle = handle;
    memcpy(s->origin_pub, origin_pubkey, 32);
    rtun_wake_locked();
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
    int64_t now = platform_time_monotonic_ms();
    uint32_t written = 0;
    rtun_lock();
    struct rtun_slot *s = rtun_find_locked(handle);
    bool accept = ok && g_rtun_running && s && !s->opened && !s->remote_closed;
    if (accept) {
        s->sock = rtun_dial_loopback(port, &s->connecting);
        accept = s->sock != PLATFORM_SOCKET_INVALID;
    }
    if (accept) {
        s->opened = true;
        snprintf(s->peer_id, sizeof(s->peer_id), "%s", peer_id);
        s->target_port = port;
        s->next_recheck_ms = now + RTUN_RECHECK_MS;
        int64_t due = atomic_load(&g_rtun_recheck_due_ms);
        if (due == 0 || s->next_recheck_ms < due)
            atomic_store(&g_rtun_recheck_due_ms, s->next_recheck_ms);
        if (rtun_append_pending_locked(s, tail, tail_len))
            written = rtun_flush_slot_locked(s);
    } else if (s && !s->opened) {
        rtun_slot_clear_locked(s);
    }
    rtun_wake_locked();
    rtun_unlock();
    mesh_relay_grant(handle, written);
    if (!accept) {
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
    if (!g_rtun_running || !s || s->remote_closed || s->local_hangup) {
        rtun_unlock();
        return;
    }
    if (!is_client && !s->opened) {
        size_t need = 8u - s->hdr_got;
        size_t take = len < need ? len : need;
        /* The demux replays the already credited magic as the first callback. */
        uint32_t consumed = s->hdr_got == 0 ? 0 : (uint32_t)take;
        memcpy(s->hdr + s->hdr_got, data, take);
        s->hdr_got += take;
        rtun_wake_locked();
        if (s->hdr_got == 8u) {
            need_open = true;
            memcpy(origin_pub, s->origin_pub, 32);
            memcpy(hdr, s->hdr, 8);
            tail = data + take;
            tail_len = len - take;
        }
        rtun_unlock();
        mesh_relay_grant(handle, consumed);
        if (need_open)
            rtun_finish_acceptor_open(handle, origin_pub, hdr, tail, tail_len);
        return;
    }
    uint32_t written = 0;
    if (rtun_append_pending_locked(s, data, len))
        written = rtun_flush_slot_locked(s);
    rtun_wake_locked();
    rtun_unlock();
    mesh_relay_grant(handle, written);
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
    if (s && g_rtun_running) {
        s->remote_closed = true;
        rtun_wake_locked();
    }
    rtun_unlock();
}

static const uint8_t k_rtun_magic[MESH_RELAY_SERVICE_MAGIC_LEN] = {
    'Z', 'T', 'U', 'N'
};

static bool rtun_available(void)
{
    rtun_lock();
    bool running = g_rtun_running;
    rtun_unlock();
    return running;
}

static enum mesh_stream_refusal rtun_reserve_outbound(uint32_t handle)
{
    rtun_lock();
    enum mesh_stream_refusal result = MESH_STREAM_REFUSED_UNAVAILABLE;
    if (g_rtun_running) {
        struct rtun_slot *s = rtun_alloc_locked();
        result = s ? MESH_STREAM_OK : MESH_STREAM_REFUSED_CAP;
        if (s)
            s->handle = handle;
    }
    rtun_unlock();
    return result;
}

static void rtun_cancel_outbound(uint32_t handle)
{
    rtun_lock();
    struct rtun_slot *s = rtun_find_locked(handle);
    if (s)
        rtun_slot_clear_locked(s);
    rtun_unlock();
    (void)mesh_relay_close(handle);
}

static bool rtun_install_outbound(uint32_t handle, platform_socket_t sock,
                                  const uint8_t *prefix, size_t prefix_len,
                                  uint64_t listener_id)
{
    rtun_lock();
    struct rtun_slot *s = rtun_find_locked(handle);
    bool installed = g_rtun_running && s && !s->remote_closed &&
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

    if (!rtun_available())
        return MESH_STREAM_REFUSED_UNAVAILABLE;

    uint32_t handle = 0;
    enum mesh_stream_refusal r =
        mesh_relay_open_service(target_static, k_rtun_magic, &handle);
    if (r != MESH_STREAM_OK)
        return r;

    r = rtun_reserve_outbound(handle);
    if (r != MESH_STREAM_OK || !mesh_relay_send(handle, header, header_len)) {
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

static bool rtun_pending_locked(const struct rtun_slot *s)
{
    return s->prefix_off < s->prefix_len || s->pending_off < s->pending_len;
}

static bool rtun_finished_locked(const struct rtun_slot *s)
{
    if (!s->opened)
        return s->is_acceptor && s->remote_closed;
    return s->close_wanted ||
           ((s->remote_closed || (s->local_eof && (s->is_acceptor || s->local_hangup))) &&
            !rtun_pending_locked(s));
}

static void rtun_try_reclaim(size_t index)
{
    platform_socket_t sock = PLATFORM_SOCKET_INVALID;
    uint32_t handle = 0;
    rtun_lock();
    struct rtun_slot *s = &g_rtuns[index];
    if (g_rtun_running && s->used && rtun_finished_locked(s)) {
        sock = s->sock;
        handle = s->handle;
        rtun_slot_clear_locked(s);
    }
    rtun_unlock();
    rtun_sock_close(&sock);
    if (handle)
        (void)mesh_relay_close(handle);
}

struct rtun_recheck_job {
    uint32_t handle;
    uint8_t origin[32];
    char peer_id[65];
    uint16_t port;
};

static size_t rtun_collect_rechecks(struct rtun_recheck_job *jobs, int64_t now)
{
    int64_t next = 0;
    size_t count = 0;
    rtun_lock();
    for (size_t i = 0; g_rtun_running && i < MESH_TUNNEL_RELAY_MAX; i++) {
        struct rtun_slot *s = &g_rtuns[i];
        if (!s->used || !s->opened || !s->is_acceptor)
            continue;
        if (now >= s->next_recheck_ms) {
            struct rtun_recheck_job *job = &jobs[count++];
            job->handle = s->handle;
            job->port = s->target_port;
            memcpy(job->origin, s->origin_pub, sizeof(job->origin));
            memcpy(job->peer_id, s->peer_id, sizeof(job->peer_id));
            s->next_recheck_ms = now + RTUN_RECHECK_MS;
        }
        if (next == 0 || s->next_recheck_ms < next)
            next = s->next_recheck_ms;
    }
    atomic_store(&g_rtun_recheck_due_ms, next);
    rtun_unlock();
    return count;
}

static void rtun_recheck_due(int64_t now)
{
    struct rtun_recheck_job jobs[MESH_TUNNEL_RELAY_MAX];
    size_t count = rtun_collect_rechecks(jobs, now);
    for (size_t i = 0; i < count; i++) {
        const struct rtun_recheck_job *job = &jobs[i];
        if (mesh_tunnel_recheck_inbound(job->origin, job->peer_id, job->port))
            continue;
        rtun_lock();
        struct rtun_slot *s = rtun_find_locked(job->handle);
        if (g_rtun_running && s) {
            s->close_wanted = true;
            rtun_wake_locked();
        }
        rtun_unlock();
    }
}

static bool rtun_watch_slot(size_t index, platform_socket_pollfd *watch)
{
    rtun_lock();
    const struct rtun_slot *s = &g_rtuns[index];
    if (!g_rtun_running || !s->used || !s->opened || rtun_finished_locked(s)) {
        rtun_unlock();
        return false;
    }
    uint32_t handle = s->handle;
    bool hung_up = s->local_hangup;
    bool can_read = !s->connecting && !s->local_eof && !s->remote_closed &&
                    s->prefix_off == s->prefix_len;
    *watch = (platform_socket_pollfd){
        .fd = s->sock,
        .events = s->connecting || rtun_pending_locked(s) ? POLLOUT : 0,
    };
    rtun_unlock();

    /* Only the worker fills an opened slot's relay transmit queue. A
     * saturated queue rearms reads via on_tx_ready when the relay drains it. */
    if (can_read && mesh_relay_tx_room(handle) > 0)
        watch->events |= POLLIN;
    return !hung_up || (watch->events & POLLIN) != 0;
}

static void rtun_read_slot(struct rtun_slot *s, uint32_t handle, bool hung_up)
{
    bool eof = false;
    bool failed = false;
    uint8_t buf[RTUN_READ_CHUNK];
    for (unsigned burst = 0; burst < RTUN_READ_BURST_MAX; burst++) {
        size_t room = mesh_relay_tx_room(handle);
        if (room == 0)
            break;
        size_t want = room < sizeof(buf) ? room : sizeof(buf);
        int n = platform_socket_receive(s->sock, buf, want);
        if (n <= 0) {
            eof = n == 0;
            failed = n < 0 && (hung_up || !rtun_retry_later());
            break;
        }
        if (!mesh_relay_send(handle, buf, (size_t)n)) {
            failed = true;
            break;
        }
    }
    rtun_lock();
    s->local_eof |= eof;
    s->close_wanted |= failed;
    rtun_unlock();
}

static uint32_t rtun_service_output_locked(struct rtun_slot *s, short events)
{
    if (events & (POLLERR | POLLNVAL)) {
        s->close_wanted = true;
        return 0;
    }
    if (events & POLLHUP) {
        s->local_hangup = true;
        s->prefix_off = s->prefix_len;
        s->pending_off = s->pending_len;
        s->close_wanted = s->connecting || s->remote_closed;
        return 0;
    }
    if (!(events & POLLOUT))
        return 0;
    if (s->connecting) {
        int pending = 0;
        s->close_wanted = platform_socket_pending_error(s->sock, &pending) != 0 ||
                          pending != 0;
        s->connecting = false;
    }
    return rtun_flush_slot_locked(s);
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
    uint32_t written = rtun_service_output_locked(s, events);
    bool hung_up = s->local_hangup;
    bool read_ready = (events & (POLLIN | POLLHUP)) &&
                      !s->connecting && !s->close_wanted && !s->remote_closed;
    uint32_t handle = s->handle;
    rtun_unlock();
    mesh_relay_grant(handle, written);
    /* A graceful hangup can still have unread bytes. Once observed, the
     * descriptor is omitted while relay credit is exhausted so persistent
     * POLLHUP cannot spin the worker. The credit callback rearms the read. */
    if (read_ready)
        rtun_read_slot(s, handle, hung_up);
    rtun_try_reclaim(index);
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

static enum rtun_poll_result rtun_poll_once(int timeout_ms)
{
    platform_socket_pollfd watches[1 + MESH_TUNNEL_RELAY_MAX] = {
        { .fd = g_rtun_wake[0], .events = POLLIN },
    };
    size_t slots[1 + MESH_TUNNEL_RELAY_MAX];
    size_t count = 1;
    for (size_t i = 0; i < MESH_TUNNEL_RELAY_MAX; i++) {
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
    int ready = platform_socket_poll(watches, count, timeout_ms);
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
    return NULL;
}

void mesh_tunnel_relay_step(void)
{
    int64_t due = atomic_load(&g_rtun_recheck_due_ms);
    /* Pairing revalidation follows the existing supervisor schedule. The
     * socket worker wakes only for readiness, relay activity or shutdown. */
    if (due != 0) {
        int64_t now = platform_time_monotonic_ms();
        if (now >= due)
            rtun_recheck_due(now);
    }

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
    .defer_rx_credit = true,
    .on_close = rtun_on_close,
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
        if (mesh_relay_register_service(k_rtun_magic, &k_rtun_hooks)) {
            rtun_start();
            if (!g_rtun_started)
                mesh_relay_unregister_service(k_rtun_magic);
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
        if (s->used)
            rtun_sock_close(&s->sock);
        rtun_slot_clear_locked(s);
        rtun_unlock();
        if (handle)
            (void)mesh_relay_close(handle);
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
    atomic_store(&g_rtun_recheck_due_ms, 0);
    rtun_unlock();
    g_rtun_started = false;
    rtun_release_slots();
    return true;
}

void mesh_tunnel_relay_shutdown(void)
{
    pthread_mutex_lock(&g_rtun_lifecycle);
    if (rtun_stop())
        mesh_relay_unregister_service(k_rtun_magic);
    pthread_mutex_unlock(&g_rtun_lifecycle);
}

#ifdef ZCL_TESTING
bool mesh_tunnel_relay_test_stopped(void);
bool mesh_tunnel_relay_test_wait_for_poll(void);

bool mesh_tunnel_relay_test_wait_for_poll(void)
{
    rtun_lock();
    while (g_rtun_running && !g_rtun_test_poll_armed)
        zcl_cond_wait(&g_rtun_test_processed, &g_rtun_lock);
    bool armed = g_rtun_running && g_rtun_test_poll_armed;
    rtun_unlock();
    return armed;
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
}
#endif
