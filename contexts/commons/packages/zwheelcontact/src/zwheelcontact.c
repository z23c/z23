/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zwheelcontact/zwheelcontact.h"
#include <math.h>
#include <string.h>

enum { COURSE_N = 128, COURSE_SIDE = 129, COURSE_TICKS = 360 };

static double course_h[COURSE_SIDE * COURSE_SIDE];
static unsigned char course_s[COURSE_N * COURSE_N];
static ztl_grid course_grid;

unsigned zwheelcontact_value(unsigned x)
{
    return x;
}

static double profile(double x)
{
    if (x < 16) return 0;
    if (x < 36) return (x - 16) * 0.2;
    if (x < 40) return 4;
    if (x < 44) return 4 - (x - 40);
    return 0;
}

static unsigned char material(double x)
{
    if (x < 44) return ZC_DRY;
    if (x < 72) return ZC_GRAVEL;
    if (x < 110) return ZC_ICE;
    return ZC_DRY;
}

static void build_course(void)
{
    for (unsigned z = 0; z < COURSE_SIDE; ++z)
        for (unsigned x = 0; x < COURSE_SIDE; ++x)
            course_h[(size_t)z * COURSE_SIDE + x] = profile((double)x);
    for (unsigned z = 0; z < COURSE_N; ++z)
        for (unsigned x = 0; x < COURSE_N; ++x)
            course_s[(size_t)z * COURSE_N + x] = material((double)x + 0.5);
    course_grid = (ztl_grid){course_h, (size_t)COURSE_SIDE * COURSE_SIDE, COURSE_N, 1};
}

bool zwc_spawn(struct zwc_vehicle *vehicle, const struct zwc_terrain *terrain,
               double x, double z, double speed)
{
    ztl_surface ground;
    double spin;
    if (!vehicle || !terrain || !terrain->grid || !isfinite(speed)) return false;
    if (!ztl_sample(terrain->grid, x, z, &ground)) return false;
    memset(vehicle, 0, sizeof *vehicle);
    vehicle->car = zchassis_default();
    vehicle->chassis.x = x;
    vehicle->chassis.y = z;
    vehicle->chassis.vx = speed;
    vehicle->z_height = ground.height + vehicle->car.cg_height;
    spin = speed / vehicle->car.radius;
    for (int i = 0; i < ZWC_WHEELS; ++i) vehicle->chassis.omega[i] = spin;
    return isfinite(vehicle->z_height);
}

bool zwc_course_prepare(struct zwc_terrain *terrain, struct zwc_vehicle *vehicle)
{
    if (!terrain || !vehicle) return false;
    build_course();
    terrain->grid = &course_grid;
    terrain->surface = course_s;
    if (!zwc_spawn(vehicle, terrain, 8, 64, 14)) return false;
    vehicle->throttle = 0.22;
    return true;
}

static uint64_t mix(uint64_t hash, int32_t value)
{
    return (hash ^ (uint64_t)(uint32_t)value) * UINT64_C(1099511628211);
}

static int32_t quantize(double value, double scale)
{
    double scaled;
    if (!isfinite(value)) return 0;
    scaled = value * scale;
    if (scaled > 2e9) return 2000000000;
    if (scaled < -2e9) return -2000000000;
    return (int32_t)llround(scaled);
}

uint64_t zwc_hash_vehicle(uint64_t hash, const struct zwc_vehicle *vehicle)
{
    hash = mix(hash, quantize(vehicle->chassis.x, 100));
    hash = mix(hash, quantize(vehicle->z_height, 100));
    hash = mix(hash, quantize(vehicle->chassis.vx, 100));
    hash = mix(hash, quantize(vehicle->chassis.pitch, 100));
    hash = mix(hash, vehicle->airborne ? 1 : 0);
    hash = mix(hash, quantize(vehicle->wheel[ZWC_FL].load, 0.01));
    return hash ? hash : 1;
}

uint64_t zwc_course_digest(void)
{
    struct zwc_terrain terrain;
    struct zwc_vehicle vehicle;
    uint64_t hash = UINT64_C(14695981039346656037);
    if (!zwc_course_prepare(&terrain, &vehicle)) return 0;
    for (int i = 0; i < COURSE_TICKS; ++i) {
        if (!zwc_step(&terrain, &vehicle, 1.0 / 60.0)) return 0;
        hash = zwc_hash_vehicle(hash, &vehicle);
    }
    return hash;
}
