/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * SPDX-License-Identifier: Apache-2.0
 * purpose: Internal interface between mesh_tun.c ("ip" stream service) and
 * mesh_tun_dev.c (optional Linux /dev/net/tun device lifecycle).
 */

#ifndef ZCL_CONFIG_MESH_TUN_INTERNAL_H
#define ZCL_CONFIG_MESH_TUN_INTERNAL_H

#include "config/mesh_tun.h"

#include <stddef.h>
#include <stdint.h>

void mesh_tun_dev_write(const uint8_t *pkt, size_t len);
void mesh_tun_dev_snapshot(enum mesh_tun_mode *mode_out, bool *configured_out,
                           bool *ipv4_ready_out, bool *ipv6_ready_out,
                           uint16_t *mtu_out,
                           char ifname_out[MESH_TUN_IFNAME_MAX],
                           char reason_out[MESH_TUN_REASON_MAX]);

#endif /* ZCL_CONFIG_MESH_TUN_INTERNAL_H */
