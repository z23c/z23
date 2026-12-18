/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZNAV_ORCA_LP_H
#define ZNAV_ORCA_LP_H

#include "znav/znav.h"

enum {
    ZNAVI_ORCA_NEAREST = 16,
    ZNAVI_ORCA_LINES = 2 * ZNAVI_ORCA_NEAREST
};

/* Admissible velocities lie to the left of direction from point. */
struct znavi_line {
    struct znav_vec2 point;
    struct znav_vec2 direction; /* unit length */
};

bool znavi_orca_violates(const struct znavi_line *lines, size_t count,
                         struct znav_vec2 velocity);

/* Velocity inside the speed disc nearest to preferred. The first hard lines
 * (obstacles) are never relaxed; if the rest are infeasible, the largest
 * violation among them is minimised. */
struct znav_vec2 znavi_orca_solve(const struct znavi_line *lines, size_t count,
                                  size_t hard, double speed,
                                  struct znav_vec2 preferred);

#endif /* ZNAV_ORCA_LP_H */
