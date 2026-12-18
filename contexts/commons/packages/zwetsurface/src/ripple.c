/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zws_internal.h"

enum { ZWS_REPEAT = 65536 };

bool zws_ripple_valid(const zws_ripple *ripple)
{
    return ripple && isfinite(ripple->x_m) && isfinite(ripple->z_m)
        && zws_nonnegative(ripple->time_s)
        && zws_nonnegative(ripple->rain_rate_mm_h);
}

static uint32_t scramble(uint32_t bits)
{
    bits = (bits ^ (bits >> 16)) * UINT32_C(0x7feb352d);
    bits = (bits ^ (bits >> 15)) * UINT32_C(0x846ca68b);
    return bits ^ (bits >> 16);
}

static double fraction(uint32_t bits)
{
    return (bits >> 8) * 0x1p-24;
}

static double wrapped_position(double world)
{
    double local = fmod(world, ZWS_REPEAT);
    return local < 0 ? local + ZWS_REPEAT : local;
}

/* One staggered impact per square metre per second. Its centre changes each
 * cycle. The wave and its slope vanish at the radial and temporal edges. */
static void add_impact(zrc_vec3 *plane, double x, double z, double clock,
                       int32_t cell_x, int32_t cell_z, uint32_t seed)
{
    uint32_t cell = ((uint32_t)cell_x & (ZWS_REPEAT - 1u))
        | (((uint32_t)cell_z & (ZWS_REPEAT - 1u)) << 16);
    uint32_t key = scramble(cell ^ seed);
    double phase = clock - fraction(key);
    double cycle = floor(phase);
    double age = (phase - cycle) / 0.8;
    if (age >= 1)
        return;

    uint32_t tick = (uint32_t)(int32_t)cycle & (ZWS_REPEAT - 1u);
    uint32_t drop = scramble(key + UINT32_C(0x9e3779b9) * tick);
    double dx = x - (cell_x + fraction(drop));
    double dz = z - (cell_z + fraction(scramble(drop ^ UINT32_C(0x85ebca6b))));
    double distance = sqrt(dx * dx + dz * dz);
    double ring = (distance - 0.36 * age) / 0.08;
    if (fabs(ring) >= 1)
        return;

    double slope = ring * (1 - ring * ring) * age * (1 - age) / (distance + 0.03);
    plane->x += slope * dx;
    plane->z += slope * dz;
}

zrc_vec3 zws_ripple_plane(const zws_ripple *ripple, double exposed_rain)
{
    zrc_vec3 plane = {0, 1, 0};
    if (exposed_rain == 0)
        return plane;

    double x = wrapped_position(ripple->x_m);
    double z = wrapped_position(ripple->z_m);
    double clock = fmod(ripple->time_s, ZWS_REPEAT);
    int32_t cell_x = (int32_t)x;
    int32_t cell_z = (int32_t)z;
    for (int dz = -1; dz <= 1; ++dz)
        for (int dx = -1; dx <= 1; ++dx)
            add_impact(&plane, x, z, clock, cell_x + dx, cell_z + dz, ripple->seed);

    double intensity = fmin(1, exposed_rain / 40);
    plane.x *= intensity;
    plane.z *= intensity;
    double inv = 1 / sqrt(1 + plane.x * plane.x + plane.z * plane.z);
    return (zrc_vec3){plane.x * inv, inv, plane.z * inv};
}

enum zcontract_err zws_ripple_normal(const zws_ripple *ripple, zrc_vec3 *out)
{
    if (!out || !zws_ripple_valid(ripple))
        return ZCONTRACT_INVALID_ARG;
    *out = zws_ripple_plane(ripple, ripple->rain_rate_mm_h);
    return ZCONTRACT_OK;
}
