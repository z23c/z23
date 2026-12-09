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

#include <stdlib.h>
#include <string.h>

#define SOCKS5_TAG "net.mesh_socks5"
#define SOCKS5_HANDSHAKE_CAP 512u
#define SOCKS5_ACCEPTS_PER_STEP 8u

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
};

struct mesh_socks5_proxy {
    platform_socket_t listen_sock;
    uint16_t bound_port;
    struct mesh_socks5_config cfg;
    struct socks5_conn conns[MESH_SOCKS5_CONNS_MAX];
    uint64_t accepted_total;
    uint64_t connected_total;
    uint64_t refused_total;
    uint64_t bytes_to_peer;
    uint64_t bytes_from_peer;
};

static void socks5_conn_close(struct socks5_conn *c)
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
    c->hs_len = 0;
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

static void socks5_send_reply_and_close(struct mesh_socks5_proxy *p,
                                        struct socks5_conn *c, uint8_t rep)
{
    uint8_t wire[10];
    size_t n = mesh_socks5_encode_reply(rep, MESH_SOCKS5_ATYP_IPV4, NULL, 0,
                                        wire, sizeof(wire));
    if (n > 0)
        (void)platform_socket_send_all(c->client, wire, n);
    p->refused_total++;
    socks5_conn_close(c);
}

static bool socks5_load_table(const struct mesh_socks5_proxy *p,
                              struct mesh_overlay_table *out)
{
    if (p->cfg.table_fn)
        return p->cfg.table_fn(out, p->cfg.table_ctx);
    if (p->cfg.static_table) {
        *out = *p->cfg.static_table;
        return true;
    }
    mesh_overlay_table_init(out);
    return true;
}

static bool socks5_read_handshake(struct socks5_conn *c)
{
    if (c->hs_len >= sizeof(c->hs_buf))
        return false;
    int n = platform_socket_receive_nonblocking(
        c->client, c->hs_buf + c->hs_len, sizeof(c->hs_buf) - c->hs_len);
    if (n > 0) {
        c->hs_len += (size_t)n;
        return true;
    }
    if (n < 0 && socks5_retry_later())
        return true;
    return false;
}

static void socks5_consume_hs(struct socks5_conn *c, size_t n)
{
    if (n >= c->hs_len) {
        c->hs_len = 0;
        return;
    }
    memmove(c->hs_buf, c->hs_buf + n, c->hs_len - n);
    c->hs_len -= n;
}

static void socks5_step_greeting(struct mesh_socks5_proxy *p,
                                 struct socks5_conn *c)
{
    size_t consumed = 0;
    enum mesh_socks5_parse_status st =
        mesh_socks5_parse_greeting(c->hs_buf, c->hs_len, &consumed);
    if (st == MESH_SOCKS5_PARSE_INCOMPLETE)
        return;
    if (st != MESH_SOCKS5_PARSE_OK) {
        uint8_t reply[2];
        mesh_socks5_encode_method_reply(MESH_SOCKS5_AUTH_NO_ACCEPTABLE, reply);
        (void)platform_socket_send_all(c->client, reply, sizeof(reply));
        p->refused_total++;
        socks5_conn_close(c);
        return;
    }
    uint8_t reply[2];
    mesh_socks5_encode_method_reply(MESH_SOCKS5_AUTH_NONE, reply);
    if (!platform_socket_send_all(c->client, reply, sizeof(reply))) {
        p->refused_total++;
        socks5_conn_close(c);
        return;
    }
    socks5_consume_hs(c, consumed);
    c->state = SOCKS5_STATE_REQUEST;
}

static void socks5_connect_peer(struct mesh_socks5_proxy *p,
                                struct socks5_conn *c,
                                const struct mesh_overlay_entry *peer,
                                uint16_t port)
{
    uint8_t ok_reply[10];
    size_t ok_len = mesh_socks5_encode_reply(
        MESH_SOCKS5_REP_SUCCEEDED, MESH_SOCKS5_ATYP_IPV4, peer->ip.ipv4, port,
        ok_reply, sizeof(ok_reply));
    if (p->cfg.dial_fn) {
        platform_socket_t remote = p->cfg.dial_fn(peer, port, p->cfg.dial_ctx);
        if (remote == PLATFORM_SOCKET_INVALID) {
            socks5_send_reply_and_close(p, c, MESH_SOCKS5_REP_CONN_REFUSED);
            return;
        }
        (void)platform_socket_set_nonblocking(remote, true);
        (void)platform_socket_set_no_delay(remote, true);
        if (!platform_socket_send_all(c->client, ok_reply, ok_len)) {
            (void)platform_socket_close(remote);
            socks5_conn_close(c);
            return;
        }
        c->remote = remote;
        c->state = SOCKS5_STATE_BRIDGING;
        p->connected_total++;
        return;
    }
    uint64_t stream_id = 0;
    enum mesh_tunnel_refusal r =
        mesh_tunnel_attach_socket(peer->noise_pubkey, port, c->client,
                                  ok_reply, ok_len, &stream_id);
    if (r != MESH_TUNNEL_OK) {
        socks5_send_reply_and_close(p, c, MESH_SOCKS5_REP_HOST_UNREACHABLE);
        return;
    }
    /* Ownership of c->client transferred to mesh_tunnel stream (which flushes
     * ok_reply before any peer stream payload). */
    c->client = PLATFORM_SOCKET_INVALID;
    c->remote = PLATFORM_SOCKET_INVALID;
    c->state = SOCKS5_STATE_FREE;
    c->hs_len = 0;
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
        socks5_send_reply_and_close(p, c, socks5_status_to_rep(st));
        return;
    }
    struct mesh_overlay_table table;
    if (!socks5_load_table(p, &table)) {
        socks5_send_reply_and_close(p, c, MESH_SOCKS5_REP_GENERAL_FAILURE);
        return;
    }
    const struct mesh_overlay_entry *peer =
        mesh_socks5_resolve_target(&table, &req);
    if (!peer) {
        socks5_send_reply_and_close(p, c, MESH_SOCKS5_REP_HOST_UNREACHABLE);
        return;
    }
    socks5_consume_hs(c, req.consumed);
    socks5_connect_peer(p, c, peer, req.port);
}

static bool socks5_pump_direction(platform_socket_t src, platform_socket_t dst,
                                  uint64_t *counter)
{
    uint8_t buf[MESH_SOCKS5_IO_BUF];
    int n = platform_socket_receive_nonblocking(src, buf, sizeof(buf));
    if (n > 0) {
        if (!platform_socket_send_all(dst, buf, (size_t)n))
            return false;
        *counter += (uint64_t)n;
        return true;
    }
    if (n < 0 && socks5_retry_later())
        return true;
    return false;
}

static void socks5_accept_pending(struct mesh_socks5_proxy *p)
{
    for (size_t round = 0; round < SOCKS5_ACCEPTS_PER_STEP; round++) {
        struct sockaddr_in from;
        size_t from_len = sizeof(from);
        memset(&from, 0, sizeof(from));
        platform_socket_t sock = platform_socket_accept(
            p->listen_sock, (struct sockaddr *)&from, &from_len);
        if (sock == PLATFORM_SOCKET_INVALID)
            return;
        struct socks5_conn *slot = NULL;
        for (size_t i = 0; i < MESH_SOCKS5_CONNS_MAX; i++) {
            if (p->conns[i].state == SOCKS5_STATE_FREE) {
                slot = &p->conns[i];
                break;
            }
        }
        if (!slot) {
            (void)platform_socket_close(sock);
            p->refused_total++;
            continue;
        }
        (void)platform_socket_set_nonblocking(sock, true);
        (void)platform_socket_set_no_delay(sock, true);
        slot->state = SOCKS5_STATE_GREETING;
        slot->client = sock;
        slot->remote = PLATFORM_SOCKET_INVALID;
        slot->hs_len = 0;
        p->accepted_total++;
    }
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
    for (size_t i = 0; i < MESH_SOCKS5_CONNS_MAX; i++) {
        p->conns[i].client = PLATFORM_SOCKET_INVALID;
        p->conns[i].remote = PLATFORM_SOCKET_INVALID;
    }
    LOG_INFO(SOCKS5_TAG, "loopback SOCKS5 overlay proxy listening on 127.0.0.1:%u",
             (unsigned)bound);
    return p;
}

void mesh_socks5_stop(struct mesh_socks5_proxy *proxy)
{
    if (!proxy)
        return;
    if (proxy->listen_sock != PLATFORM_SOCKET_INVALID) {
        (void)platform_socket_close(proxy->listen_sock);
        proxy->listen_sock = PLATFORM_SOCKET_INVALID;
    }
    for (size_t i = 0; i < MESH_SOCKS5_CONNS_MAX; i++) {
        if (proxy->conns[i].state != SOCKS5_STATE_FREE)
            socks5_conn_close(&proxy->conns[i]);
    }
    free(proxy);
}

void mesh_socks5_step(struct mesh_socks5_proxy *proxy)
{
    if (!proxy || proxy->listen_sock == PLATFORM_SOCKET_INVALID)
        return;
    socks5_accept_pending(proxy);
    for (size_t i = 0; i < MESH_SOCKS5_CONNS_MAX; i++) {
        struct socks5_conn *c = &proxy->conns[i];
        if (c->state == SOCKS5_STATE_FREE)
            continue;
        if (c->state == SOCKS5_STATE_GREETING ||
            c->state == SOCKS5_STATE_REQUEST) {
            if (!socks5_read_handshake(c)) {
                socks5_conn_close(c);
                continue;
            }
            if (c->state == SOCKS5_STATE_GREETING)
                socks5_step_greeting(proxy, c);
            if (c->state == SOCKS5_STATE_REQUEST)
                socks5_step_request(proxy, c);
            continue;
        }
        if (c->state == SOCKS5_STATE_BRIDGING) {
            if (!socks5_pump_direction(c->client, c->remote,
                                       &proxy->bytes_to_peer) ||
                !socks5_pump_direction(c->remote, c->client,
                                       &proxy->bytes_from_peer))
                socks5_conn_close(c);
        }
    }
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
    out->running = proxy->listen_sock != PLATFORM_SOCKET_INVALID;
    out->bound_port = proxy->bound_port;
    out->accepted_total = proxy->accepted_total;
    out->connected_total = proxy->connected_total;
    out->refused_total = proxy->refused_total;
    out->bytes_to_peer = proxy->bytes_to_peer;
    out->bytes_from_peer = proxy->bytes_from_peer;
    for (size_t i = 0; i < MESH_SOCKS5_CONNS_MAX; i++) {
        if (proxy->conns[i].state != SOCKS5_STATE_FREE)
            out->active_conns++;
    }
}
