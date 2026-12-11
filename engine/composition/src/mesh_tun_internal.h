/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * SPDX-License-Identifier: Apache-2.0
 * purpose: Internal interface for the "ip" stream service, VPN supervisor,
 * and optional native TUN device lifecycle.
 */

#ifndef ZCL_CONFIG_MESH_TUN_INTERNAL_H
#define ZCL_CONFIG_MESH_TUN_INTERNAL_H

#include "config/mesh_tun.h"

#include <stddef.h>
#include <stdint.h>

void mesh_tun_dev_write(const uint8_t *pkt, size_t len);
void mesh_tun_dev_snapshot(struct mesh_tun_stats *out);
/* Reclaim a faulted reader outside the VPN and stream locks. */
void mesh_tun_step(void);
void mesh_vpn_request_tick(void);
bool mesh_vpn_load_tun_table(struct mesh_overlay_table *out);

#ifdef ZCL_TESTING
void mesh_tun_dev_reset_stats(void);
#endif

#endif /* ZCL_CONFIG_MESH_TUN_INTERNAL_H */
