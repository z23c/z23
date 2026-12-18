// SPDX-License-Identifier: Apache-2.0
#include "zvsm_internal.h"

static zvsm_vec cross(zvsm_vec a, zvsm_vec b)
{
    return (zvsm_vec){a.y * b.z - a.z * b.y, a.z * b.x - a.x * b.z, a.x * b.y - a.y * b.x};
}

static double dot(zvsm_vec a, zvsm_vec b) { return a.x * b.x + a.y * b.y + a.z * b.z; }

static bool axis(double row[4], zvsm_vec basis, zvsm_vec camera, double page, uint32_t side,
                 int32_t *origin)
{
    double start = round(dot(camera, basis) / page - side * 0.5);
    double scale = (2.0 / side) / page;
    if (!isfinite(start) || start < INT32_MIN || start > INT32_MAX - (double)side + 1 ||
        !isfinite(scale) || scale <= 0)
        return false;
    *origin = (int32_t)start;
    row[0] = basis.x * scale;
    row[1] = basis.y * scale;
    row[2] = basis.z * scale;
    row[3] = -2.0 * start / side - 1;
    return true;
}

static bool valid_depth(double d) { return d > 0 && isfinite(d) && isfinite(1 / d); }

bool zvsm_clipmap(zvsm_vec camera, zvsm_vec light, double base_texel, uint32_t page_size,
                  uint32_t side, double half_depth, zvsm_cascade *out, size_t levels)
{
    zvsm_vec z, x;
    if (!out || !levels || levels > 32 || !page_size || !side || !(base_texel > 0) ||
        !valid_depth(half_depth) || !unit(light, &z))
        return false;
    zvsm_vec up = fabs(z.y) < 0.9 ? (zvsm_vec){0, 1, 0} : (zvsm_vec){1, 0, 0};
    if (!unit(cross(up, z), &x))
        return false;
    zvsm_vec y = cross(z, x);
    zvsm_cascade temp[32] = {};
    for (size_t i = 0; i < levels; ++i) {
        zvsm_cascade *c = &temp[i];
        c->texel = ldexp(base_texel, (int)i);
        double page = c->texel * page_size;
        if (!axis(c->matrix[0], x, camera, page, side, &c->x) ||
            !axis(c->matrix[1], y, camera, page, side, &c->y))
            return false;
        /* Fixed depth origin keeps cached linear depths comparable. */
        c->matrix[2][0] = z.x / half_depth;
        c->matrix[2][1] = z.y / half_depth;
        c->matrix[2][2] = z.z / half_depth;
        c->matrix[3][3] = 1;
    }
    for (size_t i = 0; i < levels; ++i)
        out[i] = temp[i];
    return true;
}
