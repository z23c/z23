/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef SKY_WORLD_SCENE_PART_H
#define SKY_WORLD_SCENE_PART_H

#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include <stdatomic.h>

enum sky_prop_kind {
    SKY_PROP_CLOUD = 1, SKY_PROP_RING, SKY_PROP_BEACON, SKY_PROP_ASTEROID, SKY_PROP_MONOLITH
};

enum {
    SKY_WORLD_SCENE_MAX_PROPS = 64,
    SKY_WORLD_HISTORY = 8,
    SKY_WORLD_PACKET = 16384
};

struct sky_world_prop {
    uint32_t kind, id; /* Unique nonzero id within the revision. */
    float pos[3], scale[3], vel[3]; /* ±1e6, [0.001, 1e4], ±1e4 */
    float rgb[3], alpha, glow; /* Color and opacity in [0,1], glow in [0,16]. */
};

struct sky_world_scene {
    uint64_t revision;
    uint32_t count;
    struct sky_world_prop props[SKY_WORLD_SCENE_MAX_PROPS];
};

/* One frame owner serializes apply, drift and undo. Borrowed views expire
 * before the next mutation. The spare page stages drift outside history. */
struct sky_world_scene_slot {
    struct sky_world_scene pages[SKY_WORLD_HISTORY + 2];
    atomic_uint active;
    unsigned history[SKY_WORLD_HISTORY], head, depth;
    uint64_t highest;
    uint8_t author[32];
};

/* Body = LE64 revision, LE32 count, then 64 bytes per prop in field order
 * (LE32 integers and binary32). Envelope appends SHA3-256(body) and a
 * deterministic SLH-DSA-SHAKE-128s signature of that digest in v1 context.
 * Encode returns zero on failure. Decode checks structure and digest only. */
size_t sky_world_scene_encode(const struct sky_world_scene *, const uint8_t secret[64],
                              uint8_t *, size_t);
bool sky_world_scene_decode(struct sky_world_scene *, const uint8_t *, size_t);
bool sky_world_scene_slot_init(struct sky_world_scene_slot *, const uint8_t author[32]);
const struct sky_world_scene *sky_world_scene_active(const struct sky_world_scene_slot *);
bool sky_world_scene_slot_apply_signed(struct sky_world_scene_slot *, const uint8_t *, size_t);
bool sky_world_scene_slot_rollback(struct sky_world_scene_slot *);
void sky_world_scene_step_drift(struct sky_world_scene_slot *, float dt);

/* Loopback only. Open once per receiver, close after polling. */
struct sky_world_live_rx {
    uintptr_t fd;
    uint16_t port;
};
bool sky_world_live_rx_open(struct sky_world_live_rx *, uint16_t port);
bool sky_world_live_rx_poll(struct sky_world_live_rx *, struct sky_world_scene_slot *);
void sky_world_live_rx_close(struct sky_world_live_rx *);

/* Zero initialize. A single producer reads a replacement file off the frame
 * thread. The single frame consumer never waits for storage. */
struct sky_world_file_rx {
    atomic_size_t ready;
    uint8_t bytes[SKY_WORLD_PACKET + 1];
};
bool sky_world_file_read(struct sky_world_file_rx *, const char *path);
bool sky_world_file_poll(struct sky_world_file_rx *, struct sky_world_scene_slot *);

#endif
