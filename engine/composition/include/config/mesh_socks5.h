/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * SPDX-License-Identifier: Apache-2.0
 * purpose: Zero-privilege loopback-only SOCKS5 overlay proxy for the Mesh VPN.
 *
 * SECURITY INVARIANTS
 * -------------------
 * - Binds STRICTLY to 127.0.0.1:<port> (port=0 picks an ephemeral port).
 *   Never binds 0.0.0.0 or any external interface.
 * - Requires ZERO root/admin privileges on Linux, macOS, and Windows.
 * - Runs RFC 1928 NO_AUTH + CONNECT and resolves destinations strictly
 *   against the paired peer overlay table (100.64.0.0/10, fd7a:0023::/32,
 *   or <alias>.z23 / <alias>.mesh).
 * - Refuses every non-overlay or unpaired target fail-closed with a proper
 *   RFC 1928 error reply and closes the socket.
 * - Bridges admitted connections over the authenticated "tcp" mesh_stream
 *   (or an explicit dial callback for deterministic loopback testing).
 */

#ifndef ZCL_CONFIG_MESH_SOCKS5_H
#define ZCL_CONFIG_MESH_SOCKS5_H

#include "platform/socket_compat.h"
#include "services/mesh_overlay_addr.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define MESH_SOCKS5_CONNS_MAX 16u
#define MESH_SOCKS5_IO_BUF 4096u

typedef bool (*mesh_socks5_table_fn)(struct mesh_overlay_table *out,
                                     void *ctx);
typedef platform_socket_t (*mesh_socks5_dial_fn)(
    const struct mesh_overlay_entry *peer, uint16_t port, void *ctx);

struct mesh_socks5_config {
    uint16_t listen_port; /* 0 = OS-assigned ephemeral port on 127.0.0.1 */
    /* A static table can seed startup when no callback is configured.
     * Only step invokes table_fn. The caller serializes access to the
     * configured table or context. */
    const struct mesh_overlay_table *static_table;
    mesh_socks5_table_fn table_fn; /* takes precedence */
    void *table_ctx;
    /* Optional worker-thread test dialer returns a connected socket and
     * transfers ownership. Keep its context valid until stop returns. */
    mesh_socks5_dial_fn dial_fn; /* NULL = bridge via mesh_tunnel_attach_socket */
    void *dial_ctx;
};

struct mesh_socks5_stats {
    bool running;
    uint16_t bound_port;
    uint64_t accepted_total;
    uint64_t connected_total;
    uint64_t refused_total;
    uint64_t active_conns;
    uint64_t bytes_to_peer;
    uint64_t bytes_from_peer;
    uint64_t outbound_backpressure_events; /* peer sends that would block */
};

struct mesh_socks5_proxy;

/* Start a loopback SOCKS5 proxy bound strictly to 127.0.0.1:<listen_port>.
 * Returns NULL if the proxy cannot start. */
struct mesh_socks5_proxy *mesh_socks5_start(
    const struct mesh_socks5_config *cfg);

/* Wake and join the proxy, then close its sockets and free the instance.
 * The caller must exclude concurrent use of the instance during stop.
 * Safe to pass NULL. */
void mesh_socks5_stop(struct mesh_socks5_proxy *proxy);

/* Refresh the overlay snapshot on the calling thread. */
void mesh_socks5_step(struct mesh_socks5_proxy *proxy);

uint16_t mesh_socks5_bound_port(const struct mesh_socks5_proxy *proxy);
void mesh_socks5_get_stats(const struct mesh_socks5_proxy *proxy,
                           struct mesh_socks5_stats *out);

#endif /* ZCL_CONFIG_MESH_SOCKS5_H */
