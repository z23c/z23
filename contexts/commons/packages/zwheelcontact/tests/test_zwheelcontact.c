/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zwheelcontact/zwheelcontact.h"
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

static int loads_clear(const struct zwc_vehicle *v)
{
    for (int i = 0; i < ZWC_WHEELS; ++i)
        if (v->wheel[i].grounded || v->wheel[i].load != 0) return 0;
    return 1;
}

static double max_comp(const struct zwc_vehicle *v)
{
    double m = 0;
    for (int i = 0; i < ZWC_WHEELS; ++i)
        if (v->wheel[i].compression > m) m = v->wheel[i].compression;
    return m;
}

static void note_course(const struct zwc_vehicle *v, double z0, int *ramp, int *air, int *land)
{
    double comp = max_comp(v);
    if (v->chassis.x > 18 && v->chassis.x < 34 && !v->airborne && v->chassis.pitch > 0.12
        && v->z_height > z0 + 1.0)
        *ramp = 1;
    if (v->airborne && loads_clear(v) && v->chassis.x >= 34 && v->chassis.x <= 56) *air = 1;
    if (*air && !v->airborne && comp >= v->car.travel - 5e-3 && comp <= v->car.travel + 1e-9)
        *land = 1;
}

static int note_calm(const struct zwc_vehicle *v, int land, int calm)
{
    if (!land || v->airborne || fabs(v->vz) >= 1.5 || fabs(max_comp(v)) >= 0.07) return 0;
    return calm + 1;
}

static int course_run(uint64_t *digest)
{
    struct zwc_terrain terrain;
    struct zwc_vehicle vehicle;
    uint64_t hash = UINT64_C(14695981039346656037);
    double z0;
    int ramp = 0, air = 0, land = 0, settle = 0, calm = 0;
    if (!zwc_course_prepare(&terrain, &vehicle)) return 1;
    z0 = vehicle.z_height;
    for (int i = 0; i < 360; ++i) {
        if (!zwc_step(&terrain, &vehicle, 1.0 / 60.0)) return 2;
        if (!isfinite(vehicle.z_height) || !isfinite(vehicle.chassis.pitch)) return 3;
        hash = zwc_hash_vehicle(hash, &vehicle);
        note_course(&vehicle, z0, &ramp, &air, &land);
        calm = note_calm(&vehicle, land, calm);
        if (calm >= 20) settle = 1;
    }
    if (!ramp || !air || !land || !settle) return 4;
    if (hash != UINT64_C(0xd003e3780758ed41) || hash != zwc_course_digest()) return 5;
    *digest = hash;
    return 0;
}

static int stop_distance(const struct zwc_terrain *terrain, double x, double speed, double *out)
{
    struct zwc_vehicle vehicle;
    double x0;
    if (!zwc_spawn(&vehicle, terrain, x, 64, speed)) return 0;
    vehicle.brake = 1;
    x0 = vehicle.chassis.x;
    for (int i = 0; i < 600; ++i) {
        if (!zwc_step(terrain, &vehicle, 1.0 / 60.0)) return 0;
        if (fabs(vehicle.chassis.vx) < 0.25) {
            *out = vehicle.chassis.x - x0;
            return 1;
        }
    }
    return 0;
}

static int brake_check(const struct zwc_terrain *terrain)
{
    double dry = 0, ice = 0;
    struct zwc_vehicle probe;
    if (!stop_distance(terrain, 4, 8, &dry) || !stop_distance(terrain, 76, 8, &ice)) return 0;
    if (!(ice > dry)) return 0;
    if (!zwc_spawn(&probe, terrain, 76, 64, 8)) return 0;
    probe.brake = 1;
    if (!zwc_step(terrain, &probe, 1.0 / 60.0)) return 0;
    return probe.wheel[ZWC_FL].friction < 0.4;
}

static int slope_check(const struct zwc_terrain *terrain)
{
    struct zwc_vehicle hill, flat, side;
    if (!zwc_spawn(&hill, terrain, 24, 64, 0) || !zwc_spawn(&flat, terrain, 6, 64, 0)) return 0;
    if (!zwc_spawn(&side, terrain, 24, 64, 0)) return 0;
    side.chassis.heading = -1.5707963267948966;
    for (int i = 0; i < 90; ++i) {
        if (!zwc_step(terrain, &hill, 1.0 / 60.0)) return 0;
        if (!zwc_step(terrain, &flat, 1.0 / 60.0)) return 0;
        if (!zwc_step(terrain, &side, 1.0 / 60.0)) return 0;
    }
    if (!(hill.chassis.vx < -1.2 && hill.chassis.vx > -3.5 && flat.chassis.vx > -0.2)) return 0;
    return side.chassis.roll > 0.10 && side.chassis.vy < -0.005;
}

int main(void)
{
    struct zwc_terrain terrain;
    struct zwc_vehicle unused;
    uint64_t digest = 0;
    int course = course_run(&digest);
    if (course) return course;
    if (!zwc_course_prepare(&terrain, &unused)) return 6;
    if (!brake_check(&terrain) || !slope_check(&terrain)) return 7;
    if (zwheelcontact_value(42u) != 42u) return 8;
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
