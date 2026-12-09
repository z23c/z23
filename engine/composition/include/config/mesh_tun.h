/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * SPDX-License-Identifier: Apache-2.0
 * purpose: Optional /dev/net/tun L3 forwarding and authenticated "ip"
 * mesh_stream service (gated by MESH_PAIRING_CAP_TUNNEL).
 *
 * SECURITY INVARIANTS
 * -------------------
 * - Every inbound "ip" packet MUST pass mesh_overlay_packet_validate_inbound
 *   (src IP == deterministic overlay IP of the Noise-authenticated peer;
 *   dst IP == this node's deterministic overlay IP); otherwise dropped and
 *   counted in inbound_refused / spoofed_refused.
 * - Every outbound L3 packet MUST pass mesh_overlay_packet_route_outbound
 *   (src IP == local overlay IP; dst IP resolves to an authorized paired
 *   peer).
 * - /dev/net/tun is strictly optional (Linux only, explicitly requested).
 *   If unavailable or unprivileged (EPERM/EACCES/ENOENT), degrades
 *   gracefully to MESH_TUN_MODE_SOCKS5_ONLY with an operator explanation.
 */

#ifndef ZCL_CONFIG_MESH_TUN_H
#define ZCL_CONFIG_MESH_TUN_H

#include "services/mesh_overlay_addr.h"
#include "services/mesh_overlay_packet.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

struct boot_svc_ctx;

#define MESH_TUN_SERVICE_NAME "ip"
#define MESH_TUN_IFNAME_MAX 16u
#define MESH_TUN_REASON_MAX 192u

enum mesh_tun_mode {
    MESH_TUN_MODE_OFF = 0,
    MESH_TUN_MODE_SOCKS5_ONLY = 1,
    MESH_TUN_MODE_ACTIVE = 2,
};

struct mesh_tun_stats {
    enum mesh_tun_mode mode;
    char ifname[MESH_TUN_IFNAME_MAX];
    char reason[MESH_TUN_REASON_MAX];
    uint64_t inbound_ok;
    uint64_t inbound_refused;
    uint64_t spoofed_refused;
    uint64_t outbound_ok;
    uint64_t outbound_refused;
    uint64_t bytes_in;
    uint64_t bytes_out;
};

typedef void (*mesh_tun_inbound_sink_fn)(const uint8_t peer_static[32],
                                         const uint8_t *pkt, size_t len,
                                         void *ctx);

const char *mesh_tun_mode_string(enum mesh_tun_mode mode);

/* Wire and tear down the "ip" mesh_stream service. */
void mesh_tun_wire(struct boot_svc_ctx *svc);
void mesh_tun_shutdown(void);

/* Attempt to open /dev/net/tun (Linux only) with IFF_TUN | IFF_NO_PI.
 * On EPERM/EACCES/ENOENT or non-Linux platforms, degrades gracefully to
 * MESH_TUN_MODE_SOCKS5_ONLY and writes a clear explanation into reason_out. */
enum mesh_tun_mode mesh_tun_open(const char *ifname_opt,
                                 char *actual_ifname_out, size_t actual_cap,
                                 char *reason_out, size_t reason_cap);

/* Set TUN mode directly to socks5_only without attempting /dev/net/tun. */
void mesh_tun_set_socks5_only(const char *reason_opt);

/* Close any open TUN fd and set mode to MESH_TUN_MODE_OFF. */
void mesh_tun_close_device(void);

/* Validate and forward one outbound L3 packet over the "ip" mesh_stream
 * to the owning paired peer in `table`. */
enum mesh_overlay_packet_verdict mesh_tun_send_packet(
    const uint8_t *pkt, size_t len, const struct mesh_overlay_table *table);

/* Drain up to 16 non-blocking packets from an active /dev/net/tun device
 * and forward each via mesh_tun_send_packet. No-op when not ACTIVE. */
void mesh_tun_pump_device(const struct mesh_overlay_table *table);

void mesh_tun_set_inbound_sink(mesh_tun_inbound_sink_fn fn, void *ctx);
void mesh_tun_get_stats(struct mesh_tun_stats *out);

#ifdef ZCL_TESTING
void mesh_tun_test_bind(struct boot_svc_ctx *svc);
void mesh_tun_test_reset(void);
void mesh_tun_test_set_local_pubkey(const uint8_t pubkey[32]);
enum mesh_tun_mode mesh_tun_test_open_path(const char *dev_path,
                                           const char *ifname_opt,
                                           char *actual_out, size_t actual_cap,
                                           char *reason_out, size_t reason_cap);
#endif

#endif /* ZCL_CONFIG_MESH_TUN_H */
