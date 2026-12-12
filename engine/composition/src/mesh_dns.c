/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * SPDX-License-Identifier: Apache-2.0
 * purpose: Zero-privilege loopback-only MagicDNS UDP responder bound strictly
 * to 127.0.0.1, delegating wire parsing and answers to mesh_dns_proto.
 */

#include "config/mesh_dns.h"

#include "base/safe_alloc.h"
#include "platform/socket_compat.h"
#include "services/mesh_dns_proto.h"
#include "util/log_macros.h"
#include "util/thread_registry.h"

#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>

#define DNS_TAG "net.mesh_dns"
#define DNS_PACKETS_PER_BATCH 32u

// supervisor-ok:the owner wakes and joins the readiness worker in mesh_dns_stop
struct mesh_dns_server {
    platform_socket_t sock;
    platform_socket_t wake[2];
    pthread_t worker;
    atomic_bool running;
    uint16_t bound_port;
    struct mesh_dns_config cfg;
    pthread_mutex_t table_mu;
    bool table_valid;
    struct mesh_overlay_table table;
    _Atomic uint64_t queries_total;
    _Atomic uint64_t answered_total;
    _Atomic uint64_t nxdomain_total;
    _Atomic uint64_t nodata_total;
    _Atomic uint64_t refused_total;
    _Atomic uint64_t errors_total;
};

static platform_socket_t dns_bind_loopback(uint16_t port, uint16_t *bound)
{
    platform_socket_t sock =
        platform_socket_open(AF_INET, SOCK_DGRAM, 0, true, true);
    if (sock == PLATFORM_SOCKET_INVALID)
        return PLATFORM_SOCKET_INVALID;
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    /* Strictly loopback (127.0.0.1); never bind 0.0.0.0. */
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (platform_socket_bind(sock, (const struct sockaddr *)&addr,
                             sizeof(addr)) != 0) {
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

static void dns_record_outcome(struct mesh_dns_server *srv,
                               enum mesh_dns_outcome outcome)
{
    switch (outcome) {
    case MESH_DNS_OUTCOME_ANSWERED:
        srv->answered_total++;
        break;
    case MESH_DNS_OUTCOME_NXDOMAIN:
        srv->nxdomain_total++;
        break;
    case MESH_DNS_OUTCOME_NODATA:
        srv->nodata_total++;
        break;
    case MESH_DNS_OUTCOME_REFUSED:
        srv->refused_total++;
        break;
    case MESH_DNS_OUTCOME_SERVFAIL:
    case MESH_DNS_OUTCOME_FORMERR:
    case MESH_DNS_OUTCOME_NOTIMP:
    case MESH_DNS_OUTCOME_DROP:
    default:
        srv->errors_total++;
        break;
    }
}

static void dns_refresh_table(struct mesh_dns_server *srv)
{
    struct mesh_overlay_table table;
    mesh_overlay_table_init(&table);
    bool valid = true;
    if (srv->cfg.static_table)
        table = *srv->cfg.static_table;
    else if (srv->cfg.table_fn)
        valid = srv->cfg.table_fn(&table, srv->cfg.table_ctx);
    pthread_mutex_lock(&srv->table_mu);
    srv->table_valid = valid;
    if (valid)
        srv->table = table;
    pthread_mutex_unlock(&srv->table_mu);
}

static void *dns_worker(void *arg);

struct mesh_dns_server *mesh_dns_start(const struct mesh_dns_config *cfg)
{
    if (!cfg)
        return NULL;
    uint16_t bound = 0;
    platform_socket_t sock = dns_bind_loopback(cfg->listen_port, &bound);
    if (sock == PLATFORM_SOCKET_INVALID) {
        LOG_WARN(DNS_TAG,
                 "failed to bind loopback MagicDNS UDP on 127.0.0.1:%u",
                 (unsigned)cfg->listen_port);
        return NULL;
    }
    struct mesh_dns_server *srv = zcl_calloc(1, sizeof(*srv), "mesh_dns_server");
    if (!srv) {
        (void)platform_socket_close(sock);
        return NULL;
    }
    srv->sock = sock;
    srv->bound_port = bound;
    srv->cfg = *cfg;
    atomic_init(&srv->running, true);
    atomic_init(&srv->queries_total, 0);
    atomic_init(&srv->answered_total, 0);
    atomic_init(&srv->nxdomain_total, 0);
    atomic_init(&srv->nodata_total, 0);
    atomic_init(&srv->refused_total, 0);
    atomic_init(&srv->errors_total, 0);
    if (!platform_socket_pair(srv->wake)) {
        LOG_ERROR(DNS_TAG, "could not create DNS wake socket pair");
        (void)platform_socket_close(sock);
        free(srv);
        return NULL;
    }
    int rc = pthread_mutex_init(&srv->table_mu, NULL);
    if (rc != 0) {
        LOG_ERROR(DNS_TAG, "could not initialize DNS table mutex: %d", rc);
        goto fail;
    }
    mesh_overlay_table_init(&srv->table);
    srv->table_valid = cfg->static_table || !cfg->table_fn;
    if (cfg->static_table)
        srv->table = *cfg->static_table;
    // thread-supervision-ok:DNS worker blocks on socket readiness and is woken and joined by mesh_dns_stop
    rc = thread_registry_spawn("zcl_mesh_dns", dns_worker, srv, &srv->worker);
    if (rc != 0) {
        LOG_ERROR(DNS_TAG, "could not start DNS worker: %d", rc);
        pthread_mutex_destroy(&srv->table_mu);
        goto fail;
    }
    LOG_INFO(DNS_TAG, "loopback MagicDNS responder listening on 127.0.0.1:%u",
             (unsigned)bound);
    return srv;

fail:
    (void)platform_socket_close(srv->wake[0]);
    (void)platform_socket_close(srv->wake[1]);
    (void)platform_socket_close(sock);
    free(srv);
    return NULL;
}

void mesh_dns_stop(struct mesh_dns_server *srv)
{
    if (!srv)
        return;
    /* The peer observes EOF or hangup while both descriptors remain owned. */
    (void)platform_socket_shutdown_both(srv->wake[1]);
    int rc = pthread_join(srv->worker, NULL);
    if (rc != 0) {
        LOG_ERROR(DNS_TAG, "could not join DNS worker: %d", rc);
        abort();
    }
    (void)platform_socket_close(srv->wake[0]);
    (void)platform_socket_close(srv->wake[1]);
    (void)platform_socket_close(srv->sock);
    pthread_mutex_destroy(&srv->table_mu);
    free(srv);
}

bool mesh_dns_sender_allowed(uint32_t ipv4)
{
    return (ipv4 >> 24) == 127u;
}

static size_t dns_dispatch_datagram(struct mesh_dns_server *srv,
                                    const struct sockaddr_in *peer, size_t from_len,
                                    const uint8_t *req, size_t len,
                                    uint8_t resp[MESH_DNS_UDP_MAX])
{
    srv->queries_total++;
    if (from_len != sizeof(*peer) || peer->sin_family != AF_INET ||
        !mesh_dns_sender_allowed(ntohl(peer->sin_addr.s_addr)) ||
        !peer->sin_port || len > MESH_DNS_UDP_MAX) {
        dns_record_outcome(srv, MESH_DNS_OUTCOME_DROP);
        return 0;
    }
    enum mesh_dns_outcome outcome = MESH_DNS_OUTCOME_DROP;
    const struct mesh_overlay_ip *local_ip =
        srv->cfg.has_local_ip ? &srv->cfg.local_ip : NULL;
    pthread_mutex_lock(&srv->table_mu);
    size_t resp_len = mesh_dns_handle_query(
        req, len, srv->table_valid ? &srv->table : NULL,
        srv->table_valid ? local_ip : NULL, resp, MESH_DNS_UDP_MAX, &outcome);
    pthread_mutex_unlock(&srv->table_mu);
    dns_record_outcome(srv, outcome);
    return resp_len;
}

#ifdef ZCL_TESTING
size_t mesh_dns_test_inject_datagram(struct mesh_dns_server *srv,
                                     const struct sockaddr_in *peer,
                                     const uint8_t *req, size_t len)
{
    uint8_t resp[MESH_DNS_UDP_MAX];
    return dns_dispatch_datagram(srv, peer, sizeof(*peer), req, len, resp);
}
#endif

static void dns_receive_batch(struct mesh_dns_server *srv)
{
    for (unsigned i = 0; i < DNS_PACKETS_PER_BATCH; i++) {
        /* Detect datagrams truncated by recvfrom at the classic UDP limit. */
        uint8_t req[MESH_DNS_UDP_MAX + 1u];
        uint8_t resp[MESH_DNS_UDP_MAX];
        struct sockaddr_storage from;
        size_t from_len = sizeof(from);
        memset(&from, 0, sizeof(from));
        int n = platform_socket_receive_from(srv->sock, req, sizeof(req),
                                             (struct sockaddr *)&from,
                                             &from_len);
        if (n < 0)
            break;
        size_t resp_len = dns_dispatch_datagram(
            srv, (const struct sockaddr_in *)&from, from_len, req, (size_t)n, resp);
        if (resp_len > 0) {
            (void)platform_socket_send_to(srv->sock, resp, resp_len,
                                          (const struct sockaddr *)&from,
                                          from_len);
        }
    }
}

static void *dns_worker(void *arg)
{
    struct mesh_dns_server *srv = arg;
    platform_socket_pollfd fds[] = {
        {.fd = srv->wake[0], .events = PLATFORM_SOCKET_POLL_READ},
        {.fd = srv->sock, .events = PLATFORM_SOCKET_POLL_READ},
    };
    while (!thread_registry_shutdown_requested()) {
        int ready = platform_socket_poll(fds, 2, -1);
        if (ready < 0 &&
            platform_socket_error_interrupted(platform_socket_last_error()))
            continue;
        if (ready > 0 && fds[0].revents)
            break;
        if (ready < 0 || (fds[1].revents & (POLLERR | POLLHUP | POLLNVAL))) {
            LOG_ERROR(DNS_TAG, "DNS socket readiness wait failed");
            break;
        }
        if (fds[1].revents & PLATFORM_SOCKET_POLL_READ)
            dns_receive_batch(srv);
    }
    atomic_store(&srv->running, false);
    return NULL;
}

void mesh_dns_step(struct mesh_dns_server *srv)
{
    if (srv)
        dns_refresh_table(srv);
}

uint16_t mesh_dns_bound_port(const struct mesh_dns_server *srv)
{
    return srv ? srv->bound_port : 0;
}

void mesh_dns_get_stats(const struct mesh_dns_server *srv,
                        struct mesh_dns_stats *out)
{
    if (!out)
        return;
    *out = srv ? (struct mesh_dns_stats){
        .running = atomic_load(&srv->running),
        .bound_port = srv->bound_port,
        .queries_total = srv->queries_total,
        .answered_total = srv->answered_total,
        .nxdomain_total = srv->nxdomain_total,
        .nodata_total = srv->nodata_total,
        .refused_total = srv->refused_total,
        .errors_total = srv->errors_total,
    } : (struct mesh_dns_stats){0};
}
