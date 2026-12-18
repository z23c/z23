/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 * purpose: select, register, and observe the optional node asset seeder.
 */
#ifndef ZCL_BOOT_ASSET_SWARM_H
#define ZCL_BOOT_ASSET_SWARM_H

#include <stdbool.h>
#include <stdint.h>

struct app_context;
struct av_sw_embedded_config;
struct zcl_service_kernel;

enum boot_asset_swarm_mode {
    BOOT_ASSET_SWARM_AUTO,
    BOOT_ASSET_SWARM_OFF,
    BOOT_ASSET_SWARM_ON,
};

bool boot_asset_swarm_enabled(const struct app_context *ctx,
                              enum boot_asset_swarm_mode mode,
                              bool listening, bool has_vault);
bool boot_asset_swarm_register_node(struct zcl_service_kernel *kernel,
                                    const struct app_context *ctx);
/* The config stays valid while registered. The kernel serializes lifecycle
 * calls to the single node seeder. Read the port after starting the kernel. */
bool boot_asset_swarm_register_service(struct zcl_service_kernel *kernel,
                                       const struct av_sw_embedded_config *config);
uint16_t boot_asset_swarm_port(void);

#endif
