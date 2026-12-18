/* SPDX-License-Identifier: Apache-2.0 */
#ifndef ZSIMSCALE_H
#define ZSIMSCALE_H

#include <stdint.h>

/* 256 slots; zss_governor is 10312 bytes of caller storage on 64-bit targets. */
#define ZSS_MAX_PEERS 256

typedef enum {
    ZSS_PRESSURE_GREEN, ZSS_PRESSURE_YELLOW, ZSS_PRESSURE_ORANGE, ZSS_PRESSURE_RED
} zss_pressure;

typedef enum {
    ZSS_ADMIT_OK, ZSS_ADMIT_THROTTLED, ZSS_ADMIT_DROPPED
} zss_admission;

typedef struct {
    double target_ms;
    uint32_t entity_budget, inbound_pps_budget;
    uint32_t split_threshold, split_hold_ticks;
    uint32_t peer_packets_per_sec, peer_bytes_per_sec;
} zss_config;

typedef struct {
    unsigned hero_hz, npc_hz, particle_budget_pct, distant_lod_bias;
    bool recommend_cell_split;
} zss_shed_plan;

typedef struct {
    uint64_t id, updated_ms, packet_credit, byte_credit;
    bool used;
} zss_peer;

/* Caller owns storage. Treat fields as read-only after initialization. */
typedef struct {
    zss_config config;
    zss_pressure tier;
    double ewma_ms;
    uint32_t active_entities, inbound_pps, dense_ticks;
    unsigned rise_ticks, fall_ticks;
    bool sampled;
    zss_peer peers[ZSS_MAX_PEERS];
} zss_governor;

zss_config zss_default_config(void);
/* Target in [0.001, 1e9] ms, other fields positive. Resets peer credits. */
bool zss_init(zss_governor *g, const zss_config *config);
/* One sample in [0, 1e9] ms per tick. Invalid input leaves state unchanged. Read g->tier. */
bool zss_step_governor(zss_governor *g, double frame_ms,
                       uint32_t active_entities, uint32_t inbound_pps);
bool zss_compute_shed_plan(const zss_governor *g, zss_shed_plan *out);
/* Supply a stable peer ID and monotonic milliseconds from a common clock. */
zss_admission zss_peer_admit(zss_governor *g, uint64_t peer_id,
                             uint64_t now_ms, uint32_t packet_bytes);

#endif
