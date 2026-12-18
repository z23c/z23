/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * SPDX-License-Identifier: Apache-2.0
 * purpose: Zero-privilege loopback-only MagicDNS UDP responder for the Mesh VPN.
 *
 * SECURITY INVARIANTS
 * -------------------
 * - Binds STRICTLY to 127.0.0.1:<port> (port=0 picks an ephemeral port).
 *   Never binds 0.0.0.0 or any external interface.
 * - Requires ZERO root/admin privileges on Linux, macOS, and Windows.
 * - Answers only local Mesh VPN overlay names (<alias>.z23, <alias>.mesh,
 *   self.z23, local.z23, self.mesh, local.mesh) via the pure CAP_NONE codec
 *   mesh_dns_handle_query(). Never performs recursive upstream resolution and
 *   never amplifies DNS response packets (QR=1 dropped).
 * - A registered worker waits for UDP socket readiness and handles bounded
 *   batches of pending queries.
 */

#ifndef ZCL_CONFIG_MESH_DNS_H
#define ZCL_CONFIG_MESH_DNS_H

#include "services/mesh_overlay_addr.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef bool (*mesh_dns_table_fn)(struct mesh_overlay_table *out, void *ctx);

struct mesh_dns_config {
    uint16_t listen_port; /* 0 = OS-assigned ephemeral port on 127.0.0.1 */
    /* The static table can seed startup. Only step invokes table_fn.
     * The caller serializes access to the configured table or context. */
    const struct mesh_overlay_table *static_table; /* takes precedence */
    mesh_dns_table_fn table_fn;
    void *table_ctx;
    bool has_local_ip;
    struct mesh_overlay_ip local_ip;
};

struct mesh_dns_stats {
    bool running;
    uint16_t bound_port;
    uint64_t queries_total;
    uint64_t answered_total;
    uint64_t nxdomain_total;
    uint64_t nodata_total;
    uint64_t refused_total;
    uint64_t errors_total;
};

struct mesh_dns_server;

/* Start a loopback MagicDNS UDP responder bound strictly to 127.0.0.1:<port>.
 * Returns NULL if the responder cannot start. */
struct mesh_dns_server *mesh_dns_start(const struct mesh_dns_config *cfg);

/* Wake and join the responder, then close its sockets and free the instance.
 * The caller must exclude concurrent use of the instance during stop.
 * Safe to pass NULL. */
void mesh_dns_stop(struct mesh_dns_server *srv);

/* Source IPv4 address in host byte order. */
bool mesh_dns_sender_allowed(uint32_t ipv4);

#ifdef ZCL_TESTING
struct sockaddr_in;
/* Return the reply length selected by the receiver without sending it. */
size_t mesh_dns_test_inject_datagram(struct mesh_dns_server *srv,
                                     const struct sockaddr_in *peer,
                                     const uint8_t *req, size_t len);
#endif

/* Refresh the overlay snapshot on the calling thread. */
void mesh_dns_step(struct mesh_dns_server *srv);

uint16_t mesh_dns_bound_port(const struct mesh_dns_server *srv);
void mesh_dns_get_stats(const struct mesh_dns_server *srv,
                        struct mesh_dns_stats *out);

#endif /* ZCL_CONFIG_MESH_DNS_H */
