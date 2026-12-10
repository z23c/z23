/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * SPDX-License-Identifier: Apache-2.0
 * purpose: Internal seam between mesh_tunnel.c and mesh_tunnel_relay.c for
 * automatic 1-hop "rel" NAT-traversal fallback (Direct -> Tor -> Relay).
 */

#ifndef ZCL_MESH_TUNNEL_INTERNAL_H
#define ZCL_MESH_TUNNEL_INTERNAL_H

#include "config/mesh_stream.h"
#include "config/mesh_tunnel.h"
#include "platform/socket_compat.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

struct boot_svc_ctx;

/* Shared admission and decode helpers in mesh_tunnel.c. */
bool mesh_tunnel_decode_open_hdr(const uint8_t *buf, size_t len,
                                 uint16_t *port_out);
enum mesh_tunnel_refusal mesh_tunnel_admit_inbound(
    const uint8_t peer_static[32], uint16_t port, char peer_id_out[65]);
bool mesh_tunnel_recheck_inbound(const uint8_t peer_static[32],
                                 const char *peer_id, uint16_t port);
void mesh_tunnel_note_stream_opened(void);

/* 1-hop relay tunnel lifecycle and fallback open (mesh_tunnel_relay.c). */
void mesh_tunnel_relay_wire(struct boot_svc_ctx *svc);
void mesh_tunnel_relay_shutdown(void);
void mesh_tunnel_relay_step(void);
enum mesh_stream_refusal mesh_tunnel_relay_open(
    const uint8_t target_static[32], const uint8_t *header, size_t header_len,
    platform_socket_t sock, const uint8_t *prefix, size_t prefix_len,
    uint64_t listener_id, uint64_t *stream_id_out);

#ifdef ZCL_TESTING
void mesh_tunnel_relay_test_bind(struct boot_svc_ctx *svc);
void mesh_tunnel_relay_test_reset(void);
#endif

#endif /* ZCL_MESH_TUNNEL_INTERNAL_H */
