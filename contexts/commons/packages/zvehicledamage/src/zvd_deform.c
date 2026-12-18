/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zvd_internal.h"

int64_t zvd_i_lim_um(int64_t delta)
{
    if (delta > 20000000)
        return 20000000;
    if (delta < -20000000)
        return -20000000;
    return delta;
}

static void clamp_len(int64_t *x, int64_t *y, int64_t *z, int64_t max_um)
{
    int64_t cx, cy, cz;
    uint64_t len;
    if (max_um < 0)
        max_um = 0;
    cx = *x;
    cy = *y;
    cz = *z;
    if (cx > max_um)
        cx = max_um;
    if (cx < -max_um)
        cx = -max_um;
    if (cy > max_um)
        cy = max_um;
    if (cy < -max_um)
        cy = -max_um;
    if (cz > max_um)
        cz = max_um;
    if (cz < -max_um)
        cz = -max_um;
    len = zvd_i_isqrt((uint64_t)(cx * cx + cy * cy + cz * cz));
    if (len == 0 || (int64_t)len <= max_um) {
        *x = cx;
        *y = cy;
        *z = cz;
        return;
    }
    *x = cx * max_um / (int64_t)len;
    *y = cy * max_um / (int64_t)len;
    *z = cz * max_um / (int64_t)len;
}

static void keep_inward(int64_t rx, int64_t ry, int64_t rz, int64_t *dx, int64_t *dy, int64_t *dz)
{
    int64_t bx = zvd_i_lim_um(rx);
    int64_t by = zvd_i_lim_um(ry);
    int64_t bz = zvd_i_lim_um(rz);
    int k;
    if (*dx * bx + *dy * by + *dz * bz > 0) {
        *dx = 0;
        *dy = 0;
        *dz = 0;
        return;
    }
    for (k = 0; k < 8; k++) {
        int64_t nx = bx + *dx;
        int64_t ny = by + *dy;
        int64_t nz = bz + *dz;
        if (nx * bx + ny * by + nz * bz > 0)
            return;
        *dx /= 2;
        *dy /= 2;
        *dz /= 2;
    }
    *dx = *dy = *dz = 0;
}

static void disp_of(const struct zvd_vehicle *v, int64_t x, int64_t y, int64_t z,
                    int64_t *ox, int64_t *oy, int64_t *oz)
{
    int64_t ax = 0;
    int64_t ay = 0;
    int64_t az = 0;
    int64_t wsum = 0;
    int i;
    for (i = 0; i < ZVD_ZONE_COUNT; i++) {
        const struct zvd_zone_store *zone = &v->store[i];
        int64_t weight, crush, ux, uy, uz, scaled;
        if (zone->absorbed_mJ <= 0)
            continue;
        weight = zvd_i_weight(zone, x, y, z, zone->ix, zone->iy, zone->iz);
        if (weight <= 0)
            continue;
        crush = zvd_i_crush_um(zone);
        ux = (int64_t)zone->ix * crush / 1000000;
        uy = (int64_t)zone->iy * crush / 1000000;
        uz = (int64_t)zone->iz * crush / 1000000;
        scaled = weight >> 8;
        if (scaled < 1)
            scaled = 1;
        ax += ux * scaled;
        ay += uy * scaled;
        az += uz * scaled;
        wsum += scaled;
    }
    if (wsum <= 0) {
        *ox = 0;
        *oy = 0;
        *oz = 0;
        return;
    }
    ax /= wsum;
    ay /= wsum;
    az /= wsum;
    clamp_len(&ax, &ay, &az, v->max_crush_um);
    keep_inward(x - v->center_x, y - v->center_y, z - v->center_z, &ax, &ay, &az);
    *ox = ax;
    *oy = ay;
    *oz = az;
}

enum zvd_status zvd_deform_vertices(const struct zvd_vehicle *vehicle,
                                    const struct zvd_vec3 *rest, size_t count,
                                    struct zvd_vec3 *out, size_t capacity)
{
    size_t i;
    if (count > capacity)
        return ZVD_INVALID;
    if (count == 0)
        return ZVD_OK;
    if (!vehicle || !rest || !out)
        return ZVD_INVALID;
    for (i = 0; i < count; i++) {
        int64_t x, y, z;
        if (!zvd_i_um3(rest[i], &x, &y, &z))
            return ZVD_INVALID;
    }
    for (i = 0; i < count; i++) {
        int64_t x, y, z, dx, dy, dz;
        if (!zvd_i_um3(rest[i], &x, &y, &z))
            return ZVD_INVALID;
        disp_of(vehicle, x, y, z, &dx, &dy, &dz);
        out[i].x = (double)(x + dx) / 1000000.0;
        out[i].y = (double)(y + dy) / 1000000.0;
        out[i].z = (double)(z + dz) / 1000000.0;
    }
    return ZVD_OK;
}
