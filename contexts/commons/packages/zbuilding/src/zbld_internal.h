// Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
#ifndef ZBLD_INTERNAL_H
#define ZBLD_INTERNAL_H

#include "zbuilding/zbuilding.h"

// Shared by the preliminary-plan model (bld_model.c, bld_code.c).
struct zbld_takeoff {
    struct zbuilding_quantities q;
    double kg[ZBUILDING_FLOORS], window[ZBUILDING_ROOMS];
};
extern const double zbld_density[];
double zbld_footprint(const struct zbuilding_plan *);
bool zbld_measure(const struct zbuilding_plan *, struct zbld_takeoff *);
void zbld_gravity(const struct zbuilding_plan *, const struct zbld_takeoff *,
                  struct zbuilding_loads *);

// Interior generator. All lengths below are integer millimetres.
enum {
    ZBLD_JAMB = 100, ZBLD_FLIGHT = 1000, ZBLD_STAIR_WIDE = 2100,
    ZBLD_LANDING = 1200, ZBLD_TURN = 1100, ZBLD_INSET = 100, ZBLD_AISLE = 700,
    ZBLD_SILL = 900, ZBLD_HEADER = 2100
};
struct zbld_box { int32_t x0, y0, x1, y1; };
struct zbld_job {
    struct zbld_building *b;
    int32_t width, depth, lo, hi, door, stair_w, stair_d;
    uint64_t rng;
};

int32_t zbld_to_mm(double metres);
double zbld_to_m(int32_t mm);
struct zbld_box zbld_box_of(const struct zbld_rect *);
struct zbld_rect zbld_rect_of(struct zbld_box);
enum zbld_status zbld_layout_floor(struct zbld_job *, uint32_t floor);
void zbld_assign_roles(struct zbld_job *, uint32_t first);
enum zbld_status zbld_connect_floor(struct zbld_job *, uint32_t first);
enum zbld_status zbld_place_windows(struct zbld_job *, uint32_t first);
enum zbld_status zbld_furnish(struct zbld_job *);

#endif
