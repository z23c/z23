/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0.
 * purpose: Declare native TUN factories and Darwin packet framing helpers.
 */
#ifndef ZCL_ADAPTERS_MESH_TUN_DEVICE_H
#define ZCL_ADAPTERS_MESH_TUN_DEVICE_H

#include "ports/mesh_tun_device_port.h"

/* An empty port means the platform has no portable default. */
struct mesh_tun_device_port mesh_tun_device_default(void);

#if defined(__APPLE__)
struct mesh_tun_device_port mesh_tun_utun_device(void);
#endif
#if defined(_WIN32)
struct mesh_tun_device_port mesh_tun_wintun_device(void);
#endif

/* The stripped view borrows the frame. On failure, outputs are empty. */
bool mesh_tun_utun_strip_pi(const uint8_t *in, size_t in_len,
                           const uint8_t **out_ptr, size_t *out_len);
bool mesh_tun_utun_prepend_pi(const uint8_t *pkt, size_t pkt_len,
                              uint8_t *out_buf, size_t out_cap, size_t *out_len);

#endif
