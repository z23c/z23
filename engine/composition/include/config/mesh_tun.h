/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * SPDX-License-Identifier: Apache-2.0
 * purpose: Optional native TUN L3 forwarding and authenticated "ip"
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
 * - The native TUN device is optional and must be explicitly requested.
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

#if defined(ZCL_TESTING) && defined(__linux__)
#include <sys/types.h>
#endif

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
    bool configured;
    bool ipv4_ready;
    bool ipv6_ready;
    uint16_t mtu;
    char ifname[MESH_TUN_IFNAME_MAX];
    char reason[MESH_TUN_REASON_MAX];
    uint64_t inbound_ok;
    uint64_t inbound_refused;
    uint64_t spoofed_refused;
    uint64_t outbound_ok;
    uint64_t outbound_refused;
    uint64_t bytes_in;
    uint64_t bytes_out;
    uint64_t tun_tx_packets;      /* Packets accepted from TUN for sending. */
    uint64_t tun_rx_packets;      /* Complete packets written to TUN. */
    uint64_t tun_rx_drops_eagain; /* TUN receive queue would block. */
    uint64_t tun_rx_drops_error;  /* Short writes or other write failures. */
    uint64_t tun_tx_drops;        /* TUN packets refused or not sent. */
    uint64_t tun_pump_batches;    /* Nonempty TUN read batches. */
};

struct mesh_tun_observed_if {
    bool is_up;
    uint16_t mtu;
    bool has_ipv4;
    bool has_ipv6;
};

typedef void (*mesh_tun_inbound_sink_fn)(const uint8_t peer_static[32],
                                         const uint8_t *pkt, size_t len,
                                         void *ctx);

const char *mesh_tun_mode_string(enum mesh_tun_mode mode);

/* Wire and tear down the "ip" mesh_stream service. */
void mesh_tun_wire(struct boot_svc_ctx *svc);
void mesh_tun_shutdown(void);

/* On macOS and Windows, open a native TUN and configure the supplied IPv4,
 * optional IPv6 (all zero omits it), and overlay MTU after checking routes.
 * The portable port selects the interface and does not expose its name.
 * On Linux, open /dev/net/tun with IFF_TUN | IFF_NO_PI.
 * When `local_ip` is non-NULL, validates that it lies inside 100.64.0.0/10
 * and fd7a:23::/32, checks that no other active Linux interface or non-default
 * route already owns an overlapping 100.64.0.0/10 or fd7a:23::/32 prefix
 * (failing closed when route/interface inspection is unavailable or
 * uncertain), and configures MTU, overlay IPv4 (/10), overlay IPv6 (/32)
 * and IFF_UP directly via Linux ioctl (never installing a default or LAN
 * route). On prefix overlap, closes the fd before bringing the interface up
 * and degrades cleanly to MESH_TUN_MODE_SOCKS5_ONLY without modifying existing
 * VPN, default, or LAN routes. On EPERM/EACCES, inspects the operator-owned
 * interface read-only and admits it only when IFF_UP, observed MTU is within
 * 1280..MESH_OVERLAY_MTU, and at least one exact overlay address matches,
 * reporting observed MTU and truthful per-family readiness without mutating
 * the device; otherwise closes the fd and degrades gracefully to
 * MESH_TUN_MODE_SOCKS5_ONLY with a clear explanation in reason_out. */
enum mesh_tun_mode mesh_tun_open_configured(
    const char *ifname_opt, const struct mesh_overlay_ip *local_ip,
    char *actual_ifname_out, size_t actual_cap, char *reason_out,
    size_t reason_cap);

enum mesh_tun_mode mesh_tun_open(const char *ifname_opt,
                                 char *actual_ifname_out, size_t actual_cap,
                                 char *reason_out, size_t reason_cap);

/* Set TUN mode directly to socks5_only without opening a device. */
void mesh_tun_set_socks5_only(const char *reason_opt);

/* Close the TUN device and set mode to MESH_TUN_MODE_OFF. */
void mesh_tun_close_device(void);

/* Validate and forward one outbound L3 packet over the "ip" mesh_stream
 * to the owning paired peer in `table`. OK also covers a packet buffered
 * for version negotiation. */
enum mesh_overlay_packet_verdict mesh_tun_send_packet(
    const uint8_t *pkt, size_t len, const struct mesh_overlay_table *table);

struct mesh_tun_packet {
    const uint8_t *data;
    size_t len;
};

/* Forward packets in order, coalescing consecutive packets for one peer.
 * Returns the count sent or buffered for version negotiation. */
size_t mesh_tun_send_batch(const struct mesh_tun_packet *packets, size_t count,
                           const struct mesh_overlay_table *table);

void mesh_tun_set_inbound_sink(mesh_tun_inbound_sink_fn fn, void *ctx);
void mesh_tun_get_stats(struct mesh_tun_stats *out);

#ifdef ZCL_TESTING
struct mesh_tun_device_port;
enum mesh_tun_mode mesh_tun_test_open_port(
    const struct mesh_tun_device_port *port, const struct mesh_overlay_ip *local_ip,
    char *reason_out, size_t reason_cap);
void mesh_tun_test_write_packet(const uint8_t *pkt, size_t len);

#ifdef __linux__
typedef ssize_t (*mesh_tun_test_write_fn)(int fd, const void *pkt, size_t len);
/* On success, the device owns the nonblocking packet fd. */
bool mesh_tun_test_attach_fd(int fd, mesh_tun_test_write_fn write_fn);
bool mesh_tun_test_wait_for_batches(uint64_t batches);
#endif

struct mesh_tun_test_if_ops {
    int (*check_v4_conflict)(void *ctx, const char *ifname, char *conflict_out,
                             size_t conflict_cap);
    int (*check_v6_conflict)(void *ctx, const char *ifname, char *conflict_out,
                             size_t conflict_cap);
    int (*configure_v4)(void *ctx, const char *ifname, const uint8_t ipv4[4],
                        const uint8_t netmask[4], uint16_t mtu);
    int (*configure_v6)(void *ctx, const char *ifname, const uint8_t ipv6[16],
                        uint32_t prefix_len);
    int (*set_up)(void *ctx, const char *ifname);
    int (*inspect_if)(void *ctx, const char *ifname,
                      const struct mesh_overlay_ip *local_ip,
                      struct mesh_tun_observed_if *obs_out);
    int (*set_down)(void *ctx, const char *ifname);
    void *ctx;
};

void mesh_tun_test_bind(struct boot_svc_ctx *svc);
void mesh_tun_test_reset(void);
void mesh_tun_test_set_local_pubkey(const uint8_t pubkey[32]);
int mesh_tun_test_route_line_check(const char *line, const char *self_ifname,
                                   char *conflict_out, size_t conflict_cap);
int mesh_tun_test_v6_route_line_check(const char *line,
                                      const char *self_ifname,
                                      char *conflict_out, size_t conflict_cap);
enum mesh_tun_mode mesh_tun_test_open_path(const char *dev_path,
                                           const char *ifname_opt,
                                           char *actual_out, size_t actual_cap,
                                           char *reason_out, size_t reason_cap);
enum mesh_tun_mode mesh_tun_test_configure_active(
    const char *ifname, const struct mesh_overlay_ip *local_ip,
    const struct mesh_tun_test_if_ops *ops, char *actual_out,
    size_t actual_cap, char *reason_out, size_t reason_cap);
#endif

#endif /* ZCL_CONFIG_MESH_TUN_H */
