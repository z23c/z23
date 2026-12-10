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

#include <stdlib.h>
#include <string.h>

#define DNS_TAG "net.mesh_dns"
#define DNS_PACKETS_PER_STEP 32u

struct mesh_dns_server {
    platform_socket_t sock;
    uint16_t bound_port;
    struct mesh_dns_config cfg;
    uint64_t queries_total;
    uint64_t answered_total;
    uint64_t nxdomain_total;
    uint64_t nodata_total;
    uint64_t refused_total;
    uint64_t errors_total;
};

static platform_socket_t dns_bind_loopback(uint16_t port, uint16_t *bound)
{
    platform_socket_t sock =
        platform_socket_open(AF_INET, SOCK_DGRAM, 0, true, true);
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
    case MESH_DNS_OUTCOME_FORMERR:
    case MESH_DNS_OUTCOME_NOTIMP:
    case MESH_DNS_OUTCOME_DROP:
    default:
        srv->errors_total++;
        break;
    }
}

static const struct mesh_overlay_table *dns_resolve_table(
    const struct mesh_dns_server *srv, struct mesh_overlay_table *scratch,
    bool *loaded)
{
    if (srv->cfg.static_table)
        return srv->cfg.static_table;
    if (!srv->cfg.table_fn)
        return NULL;
    if (!*loaded) {
        mesh_overlay_table_init(scratch);
        (void)srv->cfg.table_fn(scratch, srv->cfg.table_ctx);
        *loaded = true;
    }
    return scratch;
}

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
    LOG_INFO(DNS_TAG, "loopback MagicDNS responder listening on 127.0.0.1:%u",
             (unsigned)bound);
    return srv;
}

void mesh_dns_stop(struct mesh_dns_server *srv)
{
    if (!srv)
        return;
    if (srv->sock != PLATFORM_SOCKET_INVALID) {
        (void)platform_socket_close(srv->sock);
        srv->sock = PLATFORM_SOCKET_INVALID;
    }
    free(srv);
}

void mesh_dns_step(struct mesh_dns_server *srv)
{
    if (!srv || srv->sock == PLATFORM_SOCKET_INVALID)
        return;
    struct mesh_overlay_table dynamic_table;
    bool table_loaded = false;
    const struct mesh_overlay_ip *local_ip =
        srv->cfg.has_local_ip ? &srv->cfg.local_ip : NULL;
    for (unsigned i = 0; i < DNS_PACKETS_PER_STEP; i++) {
        uint8_t req[MESH_DNS_UDP_MAX];
        uint8_t resp[MESH_DNS_UDP_MAX];
        struct sockaddr_storage from;
        size_t from_len = sizeof(from);
        memset(&from, 0, sizeof(from));
        int n = platform_socket_receive_from(srv->sock, req, sizeof(req),
                                             (struct sockaddr *)&from,
                                             &from_len);
        if (n <= 0)
            break;
        srv->queries_total++;
        const struct mesh_overlay_table *table =
            dns_resolve_table(srv, &dynamic_table, &table_loaded);
        enum mesh_dns_outcome outcome = MESH_DNS_OUTCOME_DROP;
        size_t resp_len = mesh_dns_handle_query(req, (size_t)n, table, local_ip,
                                                resp, sizeof(resp), &outcome);
        dns_record_outcome(srv, outcome);
        if (resp_len > 0 && from_len > 0) {
            (void)platform_socket_send_to(srv->sock, resp, resp_len,
                                          (const struct sockaddr *)&from,
                                          from_len);
        }
    }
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
    memset(out, 0, sizeof(*out));
    if (!srv)
        return;
    out->running = (srv->sock != PLATFORM_SOCKET_INVALID);
    out->bound_port = srv->bound_port;
    out->queries_total = srv->queries_total;
    out->answered_total = srv->answered_total;
    out->nxdomain_total = srv->nxdomain_total;
    out->nodata_total = srv->nodata_total;
    out->refused_total = srv->refused_total;
    out->errors_total = srv->errors_total;
}
