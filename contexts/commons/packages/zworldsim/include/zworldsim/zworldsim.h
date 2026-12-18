/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZWORLDSIM_H
#define ZWORLDSIM_H

#include <zscene/zscene.h>
#include <zphysics/zphysics.h>

enum {
    ZWS_PLAYER, ZWS_VEHICLE, ZWS_CRATE_A, ZWS_CRATE_B,
    ZWS_GROUND, ZWS_EAST, ZWS_WEST, ZWS_COUNT
};
enum { ZWS_HZ = 60, ZWS_FRAMES = 800, ZWS_TICKS = 300 };

typedef struct {
    unsigned body, surface;
    double impulse;
} zws_contact;

typedef struct {
    float stereo[2 * ZWS_FRAMES];
    zws_contact contacts[2 * ZWS_GROUND];
    unsigned count;
} zws_frame;

/* Stable address required while live. Inspect fields read-only. */
typedef struct {
    zscene scene;
    alignas(max_align_t) unsigned char storage[2048];
    zscene_node_t root, nodes[ZWS_COUNT];
    zphysics_body bodies[ZWS_COUNT];
    uint64_t tick, audio_digest, ground_hits, building_hits;
} zws_world;

/* Pointer-free canonical words, with trailing FNV-1a checksum. */
typedef struct { uint64_t words[4 + 6 * ZWS_GROUND + 1]; } zws_snapshot;

typedef struct {
    uint64_t ticks, digest, audio_digest, ground_hits, building_hits;
    double initial_energy, final_energy, worst_seconds;
} zws_report;

/* Arguments must be disjoint. On failure all supplied outputs are cleared,
 * including the in/out world for step. Initialize before stepping or saving. */
bool zws_world_init(zws_world *world);
bool zws_world_step(zws_world *world, zws_frame *frame);
bool zws_snapshot_save(const zws_world *world, zws_snapshot *out);
bool zws_snapshot_restore(zws_world *world, const zws_snapshot *snapshot);
bool zws_qualify_60hz(zws_report *out);

#endif
