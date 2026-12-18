/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef SKY_COMBAT_NODE_TELEMETRY_H
#define SKY_COMBAT_NODE_TELEMETRY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define SKY_NODE_TELEMETRY_JSON_MAX 16384u
#define SKY_NODE_TELEMETRY_MAX_RELAYS 32u

struct sky_node_telemetry {
    uint64_t tip_height;
    uint32_t peer_count;
    uint64_t sync_gap;
    bool healthy;
    bool offline;
    float core_glow;
    union {
        float core_pulse;
        float new_block_pulse;
    };
    uint32_t allied_relay_satellites;
    float firewall_shield_strength;
    unsigned firewall_integrity_pct;
    uint64_t last_step_tip;
    float relay_level;
    float glow_phase;
};

void sky_node_telemetry_init(struct sky_node_telemetry *t);

/* A rejected snapshot leaves every byte of t unchanged. */
bool sky_node_telemetry_parse_json(struct sky_node_telemetry *t,
                                   const char *json, size_t len);

void sky_node_telemetry_step(struct sky_node_telemetry *t, float dt);

/* False means buf was not written. */
bool sky_node_telemetry_format_hud(const struct sky_node_telemetry *t,
                                   char *buf, size_t cap);

#endif
