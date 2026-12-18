/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZWHEELCONTACT_H
#define ZWHEELCONTACT_H

/*
 * World frame is Y-up, matching ztl_grid: +X and +Z are horizontal, +Y is up.
 * Chassis planar axes reuse zchassis: chassis.x is world X, chassis.y is
 * world Z, heading 0 faces +X, and positive heading yaws toward +Z (left).
 * Body offsets are +x forward, +y left, +z up. Positive pitch is nose-up.
 * Positive roll lifts the left side. z_height is the centre-of-gravity Y.
 * Wheel order is FL, FR, RL, RR. Compression is metres, positive in bump.
 */

#include <stdbool.h>
#include <stdint.h>
#include "zchassis/zchassis.h"
#include "zterrainlod/zterrainlod.h"

enum { ZWC_FL, ZWC_FR, ZWC_RL, ZWC_RR, ZWC_WHEELS };

struct zwc_terrain {
    const ztl_grid *grid;
    const unsigned char *surface; /* row-major, grid->cells squared, ZC_* */
};

struct zwc_wheel {
    double x, y, z;
    double height;
    double nx, ny, nz;
    double compression;
    double compression_rate;
    double load;
    double friction;
    unsigned char surface;
    bool grounded;
    bool sweep_hit;
};

struct zwc_vehicle {
    struct zchassis_car car;
    struct zchassis_state chassis;
    double z_height;
    double vz;
    bool airborne;
    double throttle, brake, steer;
    struct zwc_wheel wheel[ZWC_WHEELS];
};

unsigned zwheelcontact_value(unsigned x);

bool zwc_query_wheels(const struct zwc_terrain *terrain,
                      const struct zwc_vehicle *vehicle,
                      struct zwc_wheel out[ZWC_WHEELS]);
bool zwc_step(const struct zwc_terrain *terrain, struct zwc_vehicle *vehicle, double dt);
bool zwc_spawn(struct zwc_vehicle *vehicle, const struct zwc_terrain *terrain,
               double x, double z, double speed);
bool zwc_course_prepare(struct zwc_terrain *terrain, struct zwc_vehicle *vehicle);
uint64_t zwc_hash_vehicle(uint64_t hash, const struct zwc_vehicle *vehicle);
uint64_t zwc_course_digest(void);

#endif
