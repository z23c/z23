/* SPDX-License-Identifier: Apache-2.0 */
#ifndef ZWORLDRT_H
#define ZWORLDRT_H

#include <stddef.h>
#include <stdint.h>

enum { ZWRT_WIDTH = 64, ZWRT_HZ = 120 };
typedef enum {
    ZWRT_AVATAR, ZWRT_PROP, ZWRT_VEHICLE, ZWRT_AIRCRAFT, ZWRT_LIGHT, ZWRT_PORTAL
} zwrt_kind;
typedef struct { uint32_t idx, gen; } zwrt_handle;
typedef struct {
    zwrt_kind kind;
    double world_pos[3], vel[3], quat[4], bounds_radius;
    uint32_t asset_rev, active_flags;
} zwrt_entity;

typedef struct {
    uint32_t gen[ZWRT_WIDTH], rev[ZWRT_WIDTH], flags[ZWRT_WIDTH];
    zwrt_kind kind[ZWRT_WIDTH];
    double pos[3][ZWRT_WIDTH], vel[3][ZWRT_WIDTH], quat[4][ZWRT_WIDTH];
    double radius[ZWRT_WIDTH];
} zwrt_block;

typedef struct {
    zwrt_block *blocks;
    uint64_t tick;
    uint32_t count, hint, remainder;
} zwrt_state;
typedef struct {
    zwrt_state live, scratch, prior;
    uint32_t cap, issued, max_substeps;
    size_t edit_budget;
    bool undoable, busy;
} zwrt_world;

typedef enum { ZWRT_SPAWN, ZWRT_MOVE, ZWRT_SET_ASSET_REV, ZWRT_DESTROY } zwrt_action;
typedef struct {
    zwrt_action action;
    zwrt_handle target;
    zwrt_entity value;
} zwrt_edit;

typedef struct {
    double pos[3], near_z, far_z, tan_x, tan_y;
} zwrt_camera;
typedef struct {
    zwrt_handle handle;
    zwrt_kind kind;
    uint32_t dist_bucket, asset_rev, active_flags;
    float p_rel[3], quat[4], reversed_z, radius;
} zwrt_instance;

typedef enum {
    ZWRT_INPUT, ZWRT_TX_APPLY, ZWRT_PHYSICS_FIXED_STEP, ZWRT_ANIMATION,
    ZWRT_VISIBILITY_CULL, ZWRT_RENDER_EXTRACT, ZWRT_AUDIO_MIX, ZWRT_TELEMETRY
} zwrt_phase;
typedef void (*zwrt_observer)(void *, zwrt_phase, uint64_t);
typedef void (*zwrt_driver)(void *, uint64_t, zwrt_handle, zwrt_entity *);
typedef struct {
    zwrt_observer phase;
    zwrt_driver avatar, rigid_body, vehicle, aircraft, animate;
    void *context;
} zwrt_hooks;
typedef struct {
    uint64_t elapsed_ns;
    const zwrt_edit *edits;
    size_t edit_count;
    zwrt_camera camera;
    zwrt_instance *out;
    size_t capacity;
    zwrt_hooks hooks;
    uint32_t steps, visible, lights;
} zwrt_frame;

bool zwrt_init(zwrt_world *, zwrt_block *, size_t block_count, uint32_t cap,
               uint32_t max_substeps, size_t edit_budget);
bool zwrt_get(const zwrt_world *, zwrt_handle, zwrt_entity *);
bool zwrt_handle_at(const zwrt_world *, uint32_t, zwrt_handle *);
bool zwrt_extract(const zwrt_world *, const zwrt_camera *, zwrt_instance *,
                  size_t capacity, uint32_t *visible);
bool zwrt_run(zwrt_world *, zwrt_frame *);
bool zwrt_undo_last_tx(zwrt_world *);
uint64_t zwrt_digest(const zwrt_world *);

typedef enum { ZWRT_LOW_60FPS, ZWRT_MID_60FPS, ZWRT_HIGH_120FPS } zwrt_profile;
typedef struct {
    const char *name;
    uint64_t frame_ns;
    uint32_t draws, vram_mib;
} zwrt_budget;
const zwrt_budget *zwrt_profile_budget(zwrt_profile);
bool zwrt_qualifies(zwrt_profile, uint64_t frame_ns, uint32_t draws, uint32_t vram_mib);

#endif
