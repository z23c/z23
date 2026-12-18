/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZSOUNDWORLD_H
#define ZSOUNDWORLD_H

/*
 * Caller-owned world acoustics. zsw_world is a large value type (the wet
 * fields embed two reverb networks). Keep it in static or caller-provided
 * storage. Do not allocate it on a small stack. The object must stay at the
 * address given to zsw_init; internal room links point into it.
 * Rendered PCM is interleaved stereo doubles, left then right, each sample
 * finite and inside (-1, 1).
 */

#include "zportal/zportal.h"
#include "zreverb/zreverb.h"

#include <stddef.h>
#include <stdint.h>

enum {
    ZSW_BANDS = 4,
    ZSW_MAX_ROOMS = 8,
    ZSW_MAX_PORTALS = 8,
    ZSW_MAX_EMITTERS = 8,
    ZSW_MAX_FRAMES = 4096,
    ZSW_HARM = 5,
    ZSW_STEP = 256,
    ZSW_VOICE_N = 80
};

typedef enum {
    ZSW_OK = 0,
    ZSW_ERR_ARG = 1,
    ZSW_ERR_RANGE = 2,
    ZSW_ERR_ID = 3,
    ZSW_ERR_FULL = 4,
    ZSW_ERR_STATE = 5
} zsw_status;

typedef enum {
    ZSW_CARPET = 0,
    ZSW_WOOD = 1,
    ZSW_STONE = 2,
    ZSW_TILE = 3,
    ZSW_GRAVEL = 4,
    ZSW_WATER = 5
} zsw_surface;

typedef enum {
    ZSW_FOOTSTEP = 0,
    ZSW_ENGINE = 1,
    ZSW_AMBIENT = 2,
    ZSW_VOICE = 3
} zsw_kind;

typedef struct {
    double x, y, z;
} zsw_v3;

typedef struct {
    zsw_v3 min_pt;
    zsw_v3 max_pt;
    zsw_surface surface;
    double outdoor; /* 0 inside, 1 open air */
} zsw_room_desc;

/* axis 0, 1 or 2 is the constant coordinate. u spans axis+1, v spans axis+2. */
typedef struct {
    uint32_t room_a, room_b;
    int axis;
    double plane;
    double u0, u1, v0, v1;
    double aperture; /* 0 closed .. 1 open */
    double wall_gain[ZSW_BANDS];
} zsw_portal_desc;

typedef struct {
    int active;
    zsw_kind kind;
    zsw_v3 pos;
    zsw_v3 vel;
    zsw_surface surface;
    double rpm;
    double throttle;
    double gain;
} zsw_emitter_desc;

typedef struct {
    zsw_v3 pos;
    zsw_v3 vel;
    zsw_v3 forward;
    zsw_v3 up;
} zsw_listener;

typedef struct {
    double distance_m;
    double gain[ZSW_BANDS];
    uint32_t hops;
    uint32_t from_room;
    uint32_t to_room;
} zsw_path;

typedef struct {
    double hz;
    double doppler;
    double energy;
} zsw_tone;

typedef struct {
    double peak;
    double rms;
    double dry_rms;
    double wet_rms;
    double high_ratio;
    double dominant_hz;
    uint64_t digest;
} zsw_meters;

typedef struct zsw_world {
    double rate;
    double lp_c[3];
    double blend;
    uint32_t room_count, portal_count, emitter_count;
    int listener_room;
    int tuned[2];
    zsw_listener ear;
    zsw_room_desc rooms[ZSW_MAX_ROOMS];
    zsw_portal_desc portals[ZSW_MAX_PORTALS];
    zsw_emitter_desc emitters[ZSW_MAX_EMITTERS];
    double phase[ZSW_MAX_EMITTERS][ZSW_HARM];
    double lp_s[ZSW_MAX_EMITTERS][3];
    double lp_r[ZSW_MAX_EMITTERS][3];
    double lp_n[ZSW_MAX_EMITTERS];
    double step_pcm[ZSW_MAX_EMITTERS][ZSW_STEP];
    int step_at[ZSW_MAX_EMITTERS];
    int step_n[ZSW_MAX_EMITTERS];
    uint32_t noise[ZSW_MAX_EMITTERS];
    double voice_lr[ZSW_MAX_EMITTERS][ZSW_VOICE_N][2];
    int voice_at[ZSW_MAX_EMITTERS];
    zprt_cell cells[ZSW_MAX_ROOMS];
    zprt_portal doors[ZSW_MAX_PORTALS];
    zprt_graph graph;
    zreverb wet[2];
} zsw_world;

zsw_status zsw_init(zsw_world *w, double rate);
zsw_status zsw_add_room(zsw_world *w, const zsw_room_desc *room, uint32_t *id);
zsw_status zsw_add_portal(zsw_world *w, const zsw_portal_desc *door, uint32_t *id);
zsw_status zsw_set_aperture(zsw_world *w, uint32_t id, double aperture);
zsw_status zsw_set_listener(zsw_world *w, const zsw_listener *ear);
zsw_status zsw_add_emitter(zsw_world *w, const zsw_emitter_desc *em, uint32_t *id);
zsw_status zsw_set_emitter(zsw_world *w, uint32_t id, const zsw_emitter_desc *em);
zsw_status zsw_trigger_step(zsw_world *w, uint32_t id);
zsw_status zsw_propagate(zsw_world *w, zsw_v3 from, zsw_v3 to, zsw_path *out);
zsw_status zsw_room_decay(const zsw_world *w, uint32_t id, double *low_s,
                          double *high_s, double *early);
zsw_status zsw_footstep(zsw_surface surface, double rate, double *mono, size_t frames);
zsw_status zsw_engine_probe(const zsw_world *w, uint32_t id, zsw_tone *out);
zsw_status zsw_render(zsw_world *w, double *interleaved, size_t frames,
                      zsw_meters *meters);
zsw_status zsw_digest(const double *samples, size_t count, uint64_t *out);
const char *zsw_status_name(zsw_status status);

#endif
