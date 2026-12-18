/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZSWIM_H
#define ZSWIM_H

#include "zbuoyancy/zbuoyancy.h"
#include "zcharacter/zcharacter.h"
#include "zcontract/zcontract.h"

enum zswim_mode {
    ZSWIM_DRY,
    ZSWIM_WADING,
    ZSWIM_SURFACE_SWIM,
    ZSWIM_SUBMERGED_DIVE,
    ZSWIM_WATER_EXIT
};

/* The optional height function supplies absolute surface elevation at (x,z).
 * Its samples must be finite. Current is world-space velocity in m/s. */
struct zswim_water {
    double water_y, density;
    zb_vec current;
    zb_height height;
    const void *context;
};

struct zswim_input {
    struct zchar_input land;
    double throttle; /* forward stroke effort in [0,1] */
    double yaw, pitch; /* radians, yaw zero faces -Z, positive pitch looks up */
    bool dive; /* hold to swim in 3D, release to tread and recover air */
    bool climb; /* assist onto a nearby low ledge in the stroke direction */
};

struct zswim_state {
    struct zchar_controller character;
    double mass; /* kg */
    enum zswim_mode mode;
    double immersion, oxygen, stroke_phase;
    double pitch, roll; /* animation angles in radians */
    double splash_speed; /* peak downward entry speed this tick, otherwise zero */
};

/* The capsule stays upright with position at its feet. */
enum zcontract_err zswim_init(struct zswim_state *state, double radius,
                             double height, double mass);

/* Advance by 1 us to 250 ms. The world and water are borrowed for this call.
 * Any error leaves the caller's state intact. */
enum zcontract_err zswim_step(struct zswim_state *state,
                             const struct zswim_input *input,
                             const struct zchar_world *world,
                             const struct zswim_water *water, double dt);

#endif
