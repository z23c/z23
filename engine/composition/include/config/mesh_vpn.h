/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * SPDX-License-Identifier: Apache-2.0
 * purpose: Mesh VPN overlay coordinator, live service wiring ("ping" + "ip"
 * + loopback SOCKS5 + optional /dev/net/tun), and node RPC registration.
 */

#ifndef ZCL_CONFIG_MESH_VPN_H
#define ZCL_CONFIG_MESH_VPN_H

#include "config/mesh_distcc.h"
#include "config/mesh_dns.h"
#include "config/mesh_relay.h"
#include "config/mesh_socks5.h"
#include "config/mesh_tun.h"
#include "services/mesh_overlay_addr.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

struct boot_svc_ctx;
struct rpc_table;

#define MESH_VPN_NAMES_FILE "mesh_names"

struct mesh_vpn_status {
    bool has_local_ip;
    struct mesh_overlay_ip local_ip;
    struct mesh_socks5_stats socks5;
    struct mesh_dns_stats dns;
    bool names_load_ok;
    char names_load_error[ZCL_RESULT_MSG_MAX];
    struct mesh_tun_stats tun;
    struct mesh_relay_stats relay;
    struct mesh_distcc_ipc_stats distcc;
    struct mesh_distcc_worker_stats distcc_worker;
    uint64_t ping_handled;
};

/* Wire and tear down all Mesh VPN overlay services ("ping", "ip", and the
 * supervised SOCKS5 and DNS services, and Linux TUN reader). */
void mesh_vpn_wire(struct boot_svc_ctx *svc);
void mesh_vpn_shutdown(void);

/* Load live paired peers from node_db plus optional <datadir>/mesh_names
 * aliases into a deterministic overlay table. On a names-file error,
 * keep the last successfully loaded or saved aliases for current peers. */
bool mesh_vpn_load_overlay_table(struct mesh_overlay_table *out);

/* Start loopback SOCKS5 overlay proxy on 127.0.0.1:<socks5_port> (0=auto),
 * loopback MagicDNS UDP responder on 127.0.0.1:<dns_port> (0=auto), and
 * optionally open Linux /dev/net/tun if want_tun is true (degrading
 * gracefully to socks5_only when unprivileged). */
bool mesh_vpn_up_ex(uint16_t socks5_port, uint16_t dns_port, bool want_tun,
                    const char *ifname_opt, struct mesh_vpn_status *out);

bool mesh_vpn_up(uint16_t socks5_port, bool want_tun, const char *ifname_opt,
                 struct mesh_vpn_status *out);

/* Stop loopback SOCKS5 overlay proxy and close any open TUN device. */
void mesh_vpn_down(struct mesh_vpn_status *out);

/* Snapshot current local overlay IP, SOCKS5 state, TUN state, and stats. */
void mesh_vpn_status(struct mesh_vpn_status *out);

/* Refresh the overlay table and snapshot its names-file status together. */
void mesh_vpn_status_with_table(struct mesh_vpn_status *out,
                                struct mesh_overlay_table *table);

/* Read-only transport classification for one paired Noise static identity:
 * "direct", "tor", or "offline". Never dials or mutates session state. */
const char *mesh_vpn_peer_transport(const uint8_t peer_noise[32],
                                    bool *connected_out);

/* Assign or clear a friendly MagicDNS alias (e.g. "laptop" -> "laptop.z23")
 * for one paired peer and persist <datadir>/mesh_names atomically. Passing
 * NULL or "" as alias_opt clears the peer's alias. Refuses unknown/ambiguous
 * peers, invalid DNS labels, and duplicate aliases without mutating disk. */
bool mesh_vpn_set_alias(const char *peer_query, const char *alias_opt,
                        char pairing_id_out[65],
                        char alias_out[MESH_OVERLAY_ALIAS_MAX],
                        char refusal_out[32]);

/* Resolve a peer selector (canonical 64-hex pairing id, MagicDNS alias,
 * <alias>.z23/.mesh, unique hex prefix, or overlay IPv4/IPv6) into a
 * canonical 64 lowercase hex pairing id. Returns false when unresolved. */
bool mesh_vpn_resolve_peer_hex(const char *query, char out_hex[65],
                               bool *ambiguous_out);

/* Return the assigned MagicDNS alias for a 64-hex pairing id in `table`,
 * or "" when absent or unnamed. */
const char *mesh_vpn_alias_for_hex(const struct mesh_overlay_table *table,
                                   const char *pairing_id_hex);

/* Register node RPCs: mesh_ping, mesh_vpn_up, mesh_vpn_down, mesh_vpn_status,
 * mesh_vpn_name. */
void mesh_vpn_register_rpc(struct rpc_table *table);

#endif /* ZCL_CONFIG_MESH_VPN_H */
