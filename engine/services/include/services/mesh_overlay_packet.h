/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * SPDX-License-Identifier: Apache-2.0
 * purpose: Pure CAP_NONE L3 overlay packet validator/router and RFC 1928
 * SOCKS5 wire codec for the encrypted Mesh VPN (PCN Wave 2B).
 *
 * PURITY
 * ------
 * CAP_NONE: no filesystem, no network, no clock, no heap, no globals, no
 * locks. Every input and output arrives by argument, so this module builds
 * and runs identically on Linux, macOS and Windows.
 *
 * SECURITY INVARIANTS
 * -------------------
 * - Every L3 packet is bounded by MESH_OVERLAY_MTU (1380 bytes).
 * - Inbound packets MUST carry an overlay source IP matching the exact
 *   Noise-authenticated peer's deterministic overlay address (anti-spoof)
 *   and an overlay destination IP matching this node's overlay address.
 * - Outbound packets MUST carry local overlay source IP and an overlay
 *   destination IP resolving to an authorized paired peer in the table.
 * - SOCKS5 greeting selects NO_AUTH (0x00) whenever offered.
 * - SOCKS5 CONNECT accepts ONLY overlay targets: 100.64.0.0/10 (IPv4),
 *   fd7a:0023::/32 (IPv6), or <alias>.z23 / <alias>.mesh domain names.
 *   Every non-overlay target, unsupported command, or malformed frame fails
 *   closed.
 */

#ifndef ZCL_SERVICES_MESH_OVERLAY_PACKET_H
#define ZCL_SERVICES_MESH_OVERLAY_PACKET_H

#include "services/mesh_overlay_addr.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Maximum L3 overlay packet size (fits cleanly inside one mesh_stream
 * DATA frame with Noise + P2P overhead and avoids fragmentation). */
#define MESH_OVERLAY_MTU 1380u

enum mesh_overlay_ip_version {
    MESH_OVERLAY_IP_NONE = 0,
    MESH_OVERLAY_IP_V4 = 4,
    MESH_OVERLAY_IP_V6 = 6,
};

struct mesh_overlay_packet_meta {
    enum mesh_overlay_ip_version version;
    uint8_t src_v4[4];
    uint8_t dst_v4[4];
    uint8_t src_v6[16];
    uint8_t dst_v6[16];
    uint16_t total_len;
    uint8_t header_len;
    uint8_t protocol;
};

enum mesh_overlay_packet_verdict {
    MESH_OVERLAY_PKT_OK = 0,
    MESH_OVERLAY_PKT_ERR_EMPTY = 1,
    MESH_OVERLAY_PKT_ERR_TOO_LARGE = 2,
    MESH_OVERLAY_PKT_ERR_BAD_VERSION = 3,
    MESH_OVERLAY_PKT_ERR_TRUNCATED = 4,
    MESH_OVERLAY_PKT_ERR_NON_OVERLAY_SRC = 5,
    MESH_OVERLAY_PKT_ERR_NON_OVERLAY_DST = 6,
    MESH_OVERLAY_PKT_ERR_SRC_SPOOFED = 7,
    MESH_OVERLAY_PKT_ERR_DST_MISMATCH = 8,
    MESH_OVERLAY_PKT_ERR_PEER_UNPAIRED = 9,
    MESH_OVERLAY_PKT_ERR_BAD_HEADER = 10,
};

const char *mesh_overlay_packet_verdict_string(
    enum mesh_overlay_packet_verdict v);

/* Parse one exact L3 datagram bounded by MESH_OVERLAY_MTU.
 * IPv4 permits only padding options and no fragments. IPv6 requires a
 * direct protocol (no extension chain), or No Next Header with no payload.
 * Does not check overlay membership or peer authorization. */
enum mesh_overlay_packet_verdict mesh_overlay_packet_parse(
    const uint8_t *pkt, size_t len, struct mesh_overlay_packet_meta *out);

/* Validate an inbound L3 packet from an authenticated Noise peer:
 *   1. Valid IPv4 or IPv6 header within MESH_OVERLAY_MTU.
 *   2. src lies in overlay range AND equals expected_sender (anti-spoof).
 *   3. dst lies in overlay range AND equals local_ip. */
enum mesh_overlay_packet_verdict mesh_overlay_packet_validate_inbound(
    const uint8_t *pkt, size_t len,
    const struct mesh_overlay_ip *expected_sender,
    const struct mesh_overlay_ip *local_ip,
    struct mesh_overlay_packet_meta *meta_out);

/* Validate and route an outbound L3 packet from this node:
 *   1. Valid IPv4 or IPv6 header within MESH_OVERLAY_MTU.
 *   2. src lies in overlay range AND equals local_ip.
 *   3. dst lies in overlay range AND resolves to a paired peer in `table`.
 * Sets *peer_out on MESH_OVERLAY_PKT_OK; NULL on any refusal. */
enum mesh_overlay_packet_verdict mesh_overlay_packet_route_outbound(
    const uint8_t *pkt, size_t len, const struct mesh_overlay_ip *local_ip,
    const struct mesh_overlay_table *table,
    const struct mesh_overlay_entry **peer_out,
    struct mesh_overlay_packet_meta *meta_out);

/* RFC 1928 SOCKS5 wire constants. */
#define MESH_SOCKS5_VERSION 0x05u
#define MESH_SOCKS5_AUTH_NONE 0x00u
#define MESH_SOCKS5_AUTH_NO_ACCEPTABLE 0xffu
#define MESH_SOCKS5_CMD_CONNECT 0x01u
#define MESH_SOCKS5_ATYP_IPV4 0x01u
#define MESH_SOCKS5_ATYP_DOMAIN 0x03u
#define MESH_SOCKS5_ATYP_IPV6 0x04u

#define MESH_SOCKS5_REP_SUCCEEDED 0x00u
#define MESH_SOCKS5_REP_GENERAL_FAILURE 0x01u
#define MESH_SOCKS5_REP_NOT_ALLOWED 0x02u
#define MESH_SOCKS5_REP_NET_UNREACHABLE 0x03u
#define MESH_SOCKS5_REP_HOST_UNREACHABLE 0x04u
#define MESH_SOCKS5_REP_CONN_REFUSED 0x05u
#define MESH_SOCKS5_REP_CMD_NOT_SUPPORTED 0x07u
#define MESH_SOCKS5_REP_ATYP_NOT_SUPPORTED 0x08u

enum mesh_socks5_parse_status {
    MESH_SOCKS5_PARSE_OK = 0,
    MESH_SOCKS5_PARSE_INCOMPLETE = 1,
    MESH_SOCKS5_PARSE_BAD_VERSION = 2,
    MESH_SOCKS5_PARSE_NO_ACCEPTABLE_AUTH = 3,
    MESH_SOCKS5_PARSE_UNSUPPORTED_CMD = 4,
    MESH_SOCKS5_PARSE_UNSUPPORTED_ATYP = 5,
    MESH_SOCKS5_PARSE_NON_OVERLAY_TARGET = 6,
    MESH_SOCKS5_PARSE_MALFORMED = 7,
};

struct mesh_socks5_connect_req {
    uint8_t atyp;
    uint8_t ipv4[4];
    uint8_t ipv6[16];
    char domain[256];
    uint16_t port;
    size_t consumed;
};

/* Parse client greeting: VER(0x05) NMETHODS METHODS[NMETHODS].
 * Accept exactly one complete frame with NO_AUTH (0x00) anywhere in METHODS. */
enum mesh_socks5_parse_status mesh_socks5_parse_greeting(
    const uint8_t *buf, size_t len, size_t *consumed_out);

/* Encode 2-byte server method selection reply: {0x05, method}. */
size_t mesh_socks5_encode_method_reply(uint8_t method, uint8_t out[2]);

/* Parse CONNECT request (ATYP=0x01 IPv4, 0x04 IPv6, 0x03 <alias>.z23/.mesh).
 * Fail-closed on unsupported commands, unsupported ATYP, port 0, or
 * trailing bytes or non-overlay targets. IPv4 must be assignable by
 * mesh_overlay_derive_ip. On failure the request is cleared. */
enum mesh_socks5_parse_status mesh_socks5_parse_connect_req(
    const uint8_t *buf, size_t len, struct mesh_socks5_connect_req *out);

/* Encode RFC 1928 reply (ATYP=0x01 writes 10 bytes; ATYP=0x04 writes 22).
 * If bnd_addr is NULL, writes an all-zero bind address. Returns 0 on error. */
size_t mesh_socks5_encode_reply(uint8_t rep, uint8_t atyp,
                                const uint8_t *bnd_addr, uint16_t bnd_port,
                                uint8_t *out, size_t cap);

/* Resolve a validated SOCKS5 CONNECT target against the paired peer table.
 * Returns NULL when no paired peer owns the target address or alias. */
const struct mesh_overlay_entry *mesh_socks5_resolve_target(
    const struct mesh_overlay_table *table,
    const struct mesh_socks5_connect_req *req);

#endif /* ZCL_SERVICES_MESH_OVERLAY_PACKET_H */
