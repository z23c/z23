/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * SPDX-License-Identifier: Apache-2.0
 * purpose: Zero-privilege loopback-only SOCKS5 overlay proxy.
 */

#include "config/mesh_socks5.h"
#include "config/mesh_tunnel.h"

#include "base/safe_alloc.h"
#include "platform/socket_compat.h"
#include "services/mesh_overlay_packet.h"
#include "util/log_macros.h"
#include "util/thread_registry.h"

#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>

#define SOCKS5_TAG "net.mesh_socks5"
#define SOCKS5_HANDSHAKE_CAP (7u + UINT8_MAX)
#define SOCKS5_ACCEPTS_PER_BATCH 8u

// supervisor-ok:the owner wakes and joins the readiness worker in mesh_socks5_stop
struct socks5_buffer {
    uint8_t data[MESH_SOCKS5_IO_BUF];
    size_t offset;
    size_t len;
    bool eof;
};

enum socks5_conn_state {
    SOCKS5_STATE_FREE = 0,
    SOCKS5_STATE_GREETING = 1,
    SOCKS5_STATE_REQUEST = 2,
    SOCKS5_STATE_BRIDGING = 3,
};

struct socks5_conn {
    enum socks5_conn_state state;
    platform_socket_t client;
    platform_socket_t remote;
    uint8_t hs_buf[SOCKS5_HANDSHAKE_CAP];
    size_t hs_len;
    uint8_t reply[10];
    size_t reply_offset;
    size_t reply_len;
    bool close_after_reply;
    struct socks5_buffer to_peer;
    struct socks5_buffer from_peer;
};

struct mesh_socks5_proxy {
    /* Only start/stop own and close the listener and both wake sockets. */
    platform_socket_t listen_sock;
    platform_socket_t wake[2];
    pthread_t worker;
    atomic_bool running;
    uint16_t bound_port;
    struct mesh_socks5_config cfg;
    pthread_mutex_t table_mu;
    struct mesh_overlay_table table;
    bool table_valid;
    /* The worker owns client/remote sockets while they are in these slots.
     * Stop takes ownership of surviving slots after a successful join. */
    struct socks5_conn conns[MESH_SOCKS5_CONNS_MAX];
    _Atomic uint64_t accepted_total;
    _Atomic uint64_t connected_total;
    _Atomic uint64_t refused_total;
    _Atomic uint64_t active_conns;
    _Atomic uint64_t bytes_to_peer;
    _Atomic uint64_t bytes_from_peer;
    _Atomic uint64_t outbound_backpressure_events;
};

/* Called by the worker, or by stop after pthread_join succeeds. Only closes
 * sockets still owned by this connection slot. */
static void socks5_conn_close(struct mesh_socks5_proxy *p,
                             struct socks5_conn *c)
{
    if (c->client != PLATFORM_SOCKET_INVALID) {
        (void)platform_socket_shutdown_both(c->client);
        (void)platform_socket_close(c->client);
        c->client = PLATFORM_SOCKET_INVALID;
    }
    if (c->remote != PLATFORM_SOCKET_INVALID) {
        (void)platform_socket_shutdown_both(c->remote);
        (void)platform_socket_close(c->remote);
        c->remote = PLATFORM_SOCKET_INVALID;
    }
    c->state = SOCKS5_STATE_FREE;
    p->active_conns--;
}

static bool socks5_retry_later(void)
{
    int err = platform_socket_last_error();
    return platform_socket_error_would_block(err) ||
           platform_socket_error_interrupted(err);
}

static platform_socket_t socks5_bind_loopback(uint16_t port, uint16_t *bound)
{
    platform_socket_t sock =
        platform_socket_open(AF_INET, SOCK_STREAM, 0, true, true);
    if (sock == PLATFORM_SOCKET_INVALID)
        return PLATFORM_SOCKET_INVALID;
    (void)platform_socket_set_reuse_address(sock, true);
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    /* Strictly loopback (127.0.0.1); never bind 0.0.0.0. */
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (platform_socket_bind(sock, (const struct sockaddr *)&addr,
                             sizeof(addr)) != 0 ||
        platform_socket_listen(sock, (int)MESH_SOCKS5_CONNS_MAX) != 0) {
        (void)platform_socket_close(sock);
        return PLATFORM_SOCKET_INVALID;
    }
    struct sockaddr_in got;
    size_t got_len = sizeof(got);
    memset(&got, 0, sizeof(got));
    if (platform_socket_local_address(sock, (struct sockaddr *)&got,
                                      &got_len) != 0) {
        (void)platform_socket_close(sock);
        return PLATFORM_SOCKET_INVALID;
    }
    *bound = ntohs(got.sin_port);
    return sock;
}

static uint8_t socks5_status_to_rep(enum mesh_socks5_parse_status st)
{
    switch (st) {
    case MESH_SOCKS5_PARSE_UNSUPPORTED_CMD:
        return MESH_SOCKS5_REP_CMD_NOT_SUPPORTED;
    case MESH_SOCKS5_PARSE_UNSUPPORTED_ATYP:
        return MESH_SOCKS5_REP_ATYP_NOT_SUPPORTED;
    case MESH_SOCKS5_PARSE_NON_OVERLAY_TARGET:
        return MESH_SOCKS5_REP_NOT_ALLOWED;
    default:
        return MESH_SOCKS5_REP_GENERAL_FAILURE;
    }
}

static void socks5_refuse(struct mesh_socks5_proxy *p,
                         struct socks5_conn *c, uint8_t rep)
{
    c->reply_len = mesh_socks5_encode_reply(rep, MESH_SOCKS5_ATYP_IPV4, NULL, 0,
                                             c->reply, sizeof(c->reply));
    c->close_after_reply = true;
    p->refused_total++;
}

static void socks5_refresh_table(struct mesh_socks5_proxy *p)
{
    struct mesh_overlay_table table;
    mesh_overlay_table_init(&table);
    bool valid = true;
    if (p->cfg.table_fn)
        valid = p->cfg.table_fn(&table, p->cfg.table_ctx);
    else if (p->cfg.static_table)
        table = *p->cfg.static_table;
    pthread_mutex_lock(&p->table_mu);
    p->table = table;
    p->table_valid = valid;
    pthread_mutex_unlock(&p->table_mu);
}

static bool socks5_load_table(struct mesh_socks5_proxy *p,
                              struct mesh_overlay_table *out)
{
    pthread_mutex_lock(&p->table_mu);
    *out = p->table;
    bool valid = p->table_valid;
    pthread_mutex_unlock(&p->table_mu);
    return valid;
}

/* Keep bytes after CONNECT in the socket for the tunnel's new owner. */
static size_t socks5_handshake_target(const struct socks5_conn *c)
{
    if (c->state == SOCKS5_STATE_GREETING)
        return c->hs_len < 2 ? 2u : 2u + c->hs_buf[1];
    if (c->hs_len < 4)
        return 4;
    switch (c->hs_buf[3]) {
    case MESH_SOCKS5_ATYP_IPV4:
        return 10;
    case MESH_SOCKS5_ATYP_IPV6:
        return 22;
    case MESH_SOCKS5_ATYP_DOMAIN:
        return c->hs_len < 5 ? 5u : 7u + c->hs_buf[4];
    default:
        return 4;
    }
}

static void socks5_step_greeting(struct mesh_socks5_proxy *p,
                                 struct socks5_conn *c)
{
    enum mesh_socks5_parse_status st =
        mesh_socks5_parse_greeting(c->hs_buf, c->hs_len, NULL);
    if (st == MESH_SOCKS5_PARSE_INCOMPLETE)
        return;
    if (st != MESH_SOCKS5_PARSE_OK) {
        c->reply_len = mesh_socks5_encode_method_reply(
            MESH_SOCKS5_AUTH_NO_ACCEPTABLE, c->reply);
        c->close_after_reply = true;
        p->refused_total++;
        return;
    }
    c->reply_len = mesh_socks5_encode_method_reply(MESH_SOCKS5_AUTH_NONE,
                                                    c->reply);
    c->hs_len = 0;
    c->state = SOCKS5_STATE_REQUEST;
}

static void socks5_connect_peer(struct mesh_socks5_proxy *p,
                                struct socks5_conn *c,
                                const struct mesh_overlay_entry *peer,
                                uint16_t port)
{
    size_t ok_len = mesh_socks5_encode_reply(
        MESH_SOCKS5_REP_SUCCEEDED, MESH_SOCKS5_ATYP_IPV4, peer->ip.ipv4, port,
        c->reply, sizeof(c->reply));
    if (p->cfg.dial_fn) {
        platform_socket_t remote = platform_socket_prepare(
            p->cfg.dial_fn(peer, port, p->cfg.dial_ctx));
        if (remote == PLATFORM_SOCKET_INVALID) {
            socks5_refuse(p, c, MESH_SOCKS5_REP_CONN_REFUSED);
            return;
        }
        if (!platform_socket_set_nonblocking(remote, true)) {
            (void)platform_socket_close(remote);
            socks5_refuse(p, c, MESH_SOCKS5_REP_GENERAL_FAILURE);
            return;
        }
        (void)platform_socket_set_no_delay(remote, true);
        c->remote = remote;
        c->reply_len = ok_len;
        c->state = SOCKS5_STATE_BRIDGING;
        p->connected_total++;
        return;
    }
    uint64_t stream_id = 0;
    enum mesh_tunnel_refusal r =
        mesh_tunnel_attach_socket(peer->noise_pubkey, port, c->client,
                                  c->reply, ok_len, &stream_id);
    if (r != MESH_TUNNEL_OK) {
        socks5_refuse(p, c, MESH_SOCKS5_REP_HOST_UNREACHABLE);
        return;
    }
    /* The tunnel owns the client and flushes the reply before peer payload. */
    c->client = PLATFORM_SOCKET_INVALID;
    c->remote = PLATFORM_SOCKET_INVALID;
    c->state = SOCKS5_STATE_FREE;
    p->active_conns--;
    p->connected_total++;
}

static void socks5_step_request(struct mesh_socks5_proxy *p,
                                struct socks5_conn *c)
{
    struct mesh_socks5_connect_req req;
    enum mesh_socks5_parse_status st =
        mesh_socks5_parse_connect_req(c->hs_buf, c->hs_len, &req);
    if (st == MESH_SOCKS5_PARSE_INCOMPLETE)
        return;
    if (st != MESH_SOCKS5_PARSE_OK) {
        socks5_refuse(p, c, socks5_status_to_rep(st));
        return;
    }
    struct mesh_overlay_table table;
    if (!socks5_load_table(p, &table)) {
        socks5_refuse(p, c, MESH_SOCKS5_REP_GENERAL_FAILURE);
        return;
    }
    const struct mesh_overlay_entry *peer =
        mesh_socks5_resolve_target(&table, &req);
    if (!peer) {
        socks5_refuse(p, c, MESH_SOCKS5_REP_HOST_UNREACHABLE);
        return;
    }
    socks5_connect_peer(p, c, peer, req.port);
}

static bool socks5_read_handshake(struct mesh_socks5_proxy *p,
                                 struct socks5_conn *c, short events)
{
    if (!(events & (POLLHUP | PLATFORM_SOCKET_POLL_READ)))
        return true;
    size_t remaining = socks5_handshake_target(c) - c->hs_len;
    int n = platform_socket_receive(c->client, c->hs_buf + c->hs_len,
                                    remaining);
    if (n <= 0)
        return n < 0 && !(events & POLLHUP) && socks5_retry_later();
    c->hs_len += (size_t)n;
    if (c->state == SOCKS5_STATE_GREETING)
        socks5_step_greeting(p, c);
    else
        socks5_step_request(p, c);
    return true;
}

static bool socks5_flush_reply(struct socks5_conn *c, short events)
{
    if (!(events & PLATFORM_SOCKET_POLL_WRITE))
        return !(events & POLLHUP);
    int n = platform_socket_send(c->client, c->reply + c->reply_offset,
                                 c->reply_len - c->reply_offset);
    if (n <= 0)
        return n < 0 && !(events & POLLHUP) && socks5_retry_later();
    c->reply_offset += (size_t)n;
    if (c->reply_offset < c->reply_len)
        return true;
    c->reply_len = 0;
    c->reply_offset = 0;
    return !c->close_after_reply;
}

static bool socks5_pending(const struct socks5_buffer *buffer)
{
    return buffer->offset < buffer->len;
}

static bool socks5_receive_chunk(struct socks5_buffer *buffer,
                                 platform_socket_t src, platform_socket_t dst,
                                 short events)
{
    int n = platform_socket_receive(src, buffer->data, sizeof(buffer->data));
    if (n < 0)
        return !(events & POLLHUP) && socks5_retry_later();
    if (n > 0) {
        buffer->offset = 0;
        buffer->len = (size_t)n;
        return true;
    }
    buffer->eof = true;
#ifdef _WIN32
    return shutdown(dst, SD_SEND) == 0;
#else
    return shutdown(dst, SHUT_WR) == 0;
#endif
}

static bool socks5_send_chunk(struct socks5_buffer *buffer,
                              platform_socket_t dst, short events,
                              _Atomic uint64_t *bytes_sent,
                              _Atomic uint64_t *backpressure_events)
{
    int n = platform_socket_send(dst, buffer->data + buffer->offset,
                                 buffer->len - buffer->offset);
    if (n < 0 && !(events & POLLHUP)) {
        int error = platform_socket_last_error();
        if (!platform_socket_error_would_block(error))
            return platform_socket_error_interrupted(error);
        if (backpressure_events)
            atomic_fetch_add_explicit(backpressure_events, 1, memory_order_relaxed);
        return true;
    }
    if (n <= 0)
        return false;
    buffer->offset += (size_t)n;
    *bytes_sent += (uint64_t)n;
    return true;
}

static bool socks5_forward(struct socks5_buffer *buffer,
                           platform_socket_t src, platform_socket_t dst,
                           short src_events, short dst_events,
                           _Atomic uint64_t *bytes_sent,
                           _Atomic uint64_t *backpressure_events)
{
    if (socks5_pending(buffer)) {
        if (dst_events & PLATFORM_SOCKET_POLL_WRITE)
            return socks5_send_chunk(buffer, dst, dst_events, bytes_sent,
                                     backpressure_events);
        return !(dst_events & POLLHUP);
    }
    if (buffer->eof || !(src_events & (PLATFORM_SOCKET_POLL_READ | POLLHUP)))
        return true;
    if (!socks5_receive_chunk(buffer, src, dst, src_events))
        return false;
    /* Try fresh bytes immediately. Buffered bytes wait for write readiness. */
    return !socks5_pending(buffer) ||
           socks5_send_chunk(buffer, dst, dst_events, bytes_sent,
                            backpressure_events);
}

static bool socks5_service_conn(struct mesh_socks5_proxy *p,
                                struct socks5_conn *c, short client_events,
                                short remote_events)
{
    if ((client_events | remote_events) & (POLLERR | POLLNVAL))
        return false;
    if (c->reply_len)
        return socks5_flush_reply(c, client_events);
    if (c->state != SOCKS5_STATE_BRIDGING)
        return socks5_read_handshake(p, c, client_events);
    return socks5_forward(&c->to_peer, c->client, c->remote,
                          client_events, remote_events, &p->bytes_to_peer,
                          &p->outbound_backpressure_events) &&
           socks5_forward(&c->from_peer, c->remote, c->client,
                          remote_events, client_events, &p->bytes_from_peer,
                          NULL) &&
           !(c->to_peer.eof && c->from_peer.eof);
}

static struct socks5_conn *socks5_free_slot(struct mesh_socks5_proxy *p)
{
    for (size_t i = 0; i < MESH_SOCKS5_CONNS_MAX; i++) {
        if (p->conns[i].state == SOCKS5_STATE_FREE)
            return &p->conns[i];
    }
    return NULL;
}

static bool socks5_accept_aborted(int error)
{
#ifdef _WIN32
    return error == WSAECONNABORTED || error == WSAECONNRESET;
#else
    return error == ECONNABORTED;
#endif
}

static bool socks5_accept_pending(struct mesh_socks5_proxy *p)
{
    for (size_t round = 0; round < SOCKS5_ACCEPTS_PER_BATCH; round++) {
        struct sockaddr_in from;
        size_t from_len = sizeof(from);
        memset(&from, 0, sizeof(from));
        platform_socket_t sock = platform_socket_accept(
            p->listen_sock, (struct sockaddr *)&from, &from_len);
        if (sock == PLATFORM_SOCKET_INVALID) {
            if (socks5_accept_aborted(platform_socket_last_error()))
                continue;
            return socks5_retry_later();
        }
        struct socks5_conn *slot = socks5_free_slot(p);
        if (!slot || !platform_socket_set_nonblocking(sock, true)) {
            (void)platform_socket_close(sock);
            p->refused_total++;
            continue;
        }
        (void)platform_socket_set_no_delay(sock, true);
        *slot = (struct socks5_conn){
            .state = SOCKS5_STATE_GREETING,
            .client = sock,
            .remote = PLATFORM_SOCKET_INVALID,
        };
        p->accepted_total++;
        p->active_conns++;
    }
    return true;
}

struct socks5_poll_set {
    platform_socket_pollfd fds[2u + 2u * MESH_SOCKS5_CONNS_MAX];
    size_t client_index[MESH_SOCKS5_CONNS_MAX];
    size_t remote_index[MESH_SOCKS5_CONNS_MAX];
    size_t count;
};

static size_t socks5_poll_add(struct socks5_poll_set *set,
                             platform_socket_t sock, short events)
{
    /* Index zero is reserved for the stop socket. Skip endpoints that
     * cannot make progress, including EOFs and backpressured readers. */
    if (!events)
        return 0;
    size_t index = set->count++;
    set->fds[index] = (platform_socket_pollfd){.fd = sock, .events = events};
    return index;
}

static short socks5_bridge_interest(const struct socks5_buffer *outgoing,
                                    const struct socks5_buffer *incoming)
{
    short events = 0;
    if (!outgoing->eof && !socks5_pending(outgoing))
        events |= PLATFORM_SOCKET_POLL_READ;
    if (socks5_pending(incoming))
        events |= PLATFORM_SOCKET_POLL_WRITE;
    return events;
}

static void socks5_poll_build(struct mesh_socks5_proxy *p,
                              struct socks5_poll_set *set)
{
    set->count = 0;
    (void)socks5_poll_add(set, p->wake[0], PLATFORM_SOCKET_POLL_READ);
    (void)socks5_poll_add(set, p->listen_sock, PLATFORM_SOCKET_POLL_READ);
    for (size_t i = 0; i < MESH_SOCKS5_CONNS_MAX; i++) {
        const struct socks5_conn *c = &p->conns[i];
        short client = 0, remote = 0;
        if (c->reply_len) {
            client = PLATFORM_SOCKET_POLL_WRITE;
        } else if (c->state == SOCKS5_STATE_BRIDGING) {
            client = socks5_bridge_interest(&c->to_peer, &c->from_peer);
            remote = socks5_bridge_interest(&c->from_peer, &c->to_peer);
        } else if (c->state != SOCKS5_STATE_FREE) {
            client = PLATFORM_SOCKET_POLL_READ;
        }
        set->client_index[i] = socks5_poll_add(set, c->client, client);
        set->remote_index[i] = socks5_poll_add(set, c->remote, remote);
    }
}

static void socks5_service_connections(struct mesh_socks5_proxy *p,
                                       const struct socks5_poll_set *set)
{
    for (size_t i = 0; i < MESH_SOCKS5_CONNS_MAX; i++) {
        short client = set->fds[set->client_index[i]].revents;
        short remote = set->fds[set->remote_index[i]].revents;
        if ((client || remote) &&
            !socks5_service_conn(p, &p->conns[i], client, remote))
            socks5_conn_close(p, &p->conns[i]);
    }
}

static void *socks5_worker(void *arg)
{
    struct mesh_socks5_proxy *p = arg;
    struct socks5_poll_set set;
    while (!thread_registry_shutdown_requested()) {
        socks5_poll_build(p, &set);
        int ready = platform_socket_poll(set.fds, set.count, -1);
        if (ready < 0 && platform_socket_error_interrupted(
                             platform_socket_last_error()))
            continue;
        if (ready > 0 && set.fds[0].revents)
            break;
        if (ready < 0 || (set.fds[1].revents & (POLLERR | POLLHUP | POLLNVAL))) {
            LOG_ERROR(SOCKS5_TAG, "SOCKS5 listener readiness wait failed");
            break;
        }
        socks5_service_connections(p, &set);
        if ((set.fds[1].revents & PLATFORM_SOCKET_POLL_READ) &&
            !socks5_accept_pending(p)) {
            LOG_ERROR(SOCKS5_TAG, "SOCKS5 listener accept failed: %d",
                      platform_socket_last_error());
            break;
        }
    }
    atomic_store(&p->running, false);
    return NULL;
}

struct mesh_socks5_proxy *mesh_socks5_start(
    const struct mesh_socks5_config *cfg)
{
    if (!cfg)
        return NULL;
    uint16_t bound = 0;
    platform_socket_t sock = socks5_bind_loopback(cfg->listen_port, &bound);
    if (sock == PLATFORM_SOCKET_INVALID) {
        LOG_WARN(SOCKS5_TAG, "failed to bind loopback SOCKS5 on 127.0.0.1:%u",
                 (unsigned)cfg->listen_port);
        return NULL;
    }
    struct mesh_socks5_proxy *p =
        zcl_calloc(1, sizeof(*p), "mesh_socks5_proxy");
    if (!p) {
        (void)platform_socket_close(sock);
        return NULL;
    }
    p->listen_sock = sock;
    p->bound_port = bound;
    p->cfg = *cfg;
    atomic_init(&p->running, true);
    atomic_init(&p->accepted_total, 0);
    atomic_init(&p->connected_total, 0);
    atomic_init(&p->refused_total, 0);
    atomic_init(&p->active_conns, 0);
    atomic_init(&p->bytes_to_peer, 0);
    atomic_init(&p->bytes_from_peer, 0);
    atomic_init(&p->outbound_backpressure_events, 0);
    if (!platform_socket_pair(p->wake)) {
        LOG_ERROR(SOCKS5_TAG, "could not create SOCKS5 wake socket pair");
        (void)platform_socket_close(sock);
        free(p);
        return NULL;
    }
    int rc = pthread_mutex_init(&p->table_mu, NULL);
    if (rc != 0) {
        LOG_ERROR(SOCKS5_TAG, "could not initialize SOCKS5 table mutex: %d", rc);
        goto fail;
    }
    mesh_overlay_table_init(&p->table);
    p->table_valid = cfg->table_fn == NULL;
    if (p->table_valid && cfg->static_table)
        p->table = *cfg->static_table;
    // thread-supervision-ok:SOCKS5 worker blocks on socket readiness and is woken and joined by mesh_socks5_stop
    rc = thread_registry_spawn("zcl_mesh_socks5", socks5_worker, p, &p->worker);
    if (rc != 0) {
        LOG_ERROR(SOCKS5_TAG, "could not start SOCKS5 worker: %d", rc);
        pthread_mutex_destroy(&p->table_mu);
        goto fail;
    }
    LOG_INFO(SOCKS5_TAG, "loopback SOCKS5 overlay proxy listening on 127.0.0.1:%u",
             (unsigned)bound);
    return p;

fail:
    (void)platform_socket_close(p->wake[0]);
    (void)platform_socket_close(p->wake[1]);
    (void)platform_socket_close(sock);
    free(p);
    return NULL;
}

void mesh_socks5_stop(struct mesh_socks5_proxy *proxy)
{
    if (!proxy)
        return;
    /* The peer observes EOF or hangup while both descriptors remain owned. */
    (void)platform_socket_shutdown_both(proxy->wake[1]);
    int rc = pthread_join(proxy->worker, NULL);
    if (rc != 0) {
        LOG_ERROR(SOCKS5_TAG, "could not join SOCKS5 worker: %d", rc);
        abort();
    }
    (void)platform_socket_close(proxy->wake[0]);
    (void)platform_socket_close(proxy->wake[1]);
    (void)platform_socket_close(proxy->listen_sock);
    for (size_t i = 0; i < MESH_SOCKS5_CONNS_MAX; i++) {
        if (proxy->conns[i].state != SOCKS5_STATE_FREE)
            socks5_conn_close(proxy, &proxy->conns[i]);
    }
    pthread_mutex_destroy(&proxy->table_mu);
    free(proxy);
}

void mesh_socks5_step(struct mesh_socks5_proxy *proxy)
{
    if (proxy)
        socks5_refresh_table(proxy);
}

uint16_t mesh_socks5_bound_port(const struct mesh_socks5_proxy *proxy)
{
    return proxy ? proxy->bound_port : 0;
}

void mesh_socks5_get_stats(const struct mesh_socks5_proxy *proxy,
                           struct mesh_socks5_stats *out)
{
    if (!out)
        return;
    memset(out, 0, sizeof(*out));
    if (!proxy)
        return;
    out->running = atomic_load(&proxy->running);
    out->bound_port = proxy->bound_port;
    out->accepted_total = proxy->accepted_total;
    out->connected_total = proxy->connected_total;
    out->refused_total = proxy->refused_total;
    out->active_conns = proxy->active_conns;
    out->bytes_to_peer = proxy->bytes_to_peer;
    out->bytes_from_peer = proxy->bytes_from_peer;
    out->outbound_backpressure_events = atomic_load_explicit(
        &proxy->outbound_backpressure_events, memory_order_relaxed);
}
