/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zhairshade_internal.h"
#include <math.h>

static double dot(zrc_vec3 a, zrc_vec3 b)
{
    return a.x * b.x + a.y * b.y + a.z * b.z;
}

static zrc_vec3 cross(zrc_vec3 a, zrc_vec3 b)
{
    return (zrc_vec3){a.y * b.z - a.z * b.y,
                      a.z * b.x - a.x * b.z,
                      a.x * b.y - a.y * b.x};
}

bool zhs_unit(const zrc_vec3 *in, zrc_vec3 *out)
{
    if (!in || !isfinite(in->x) || !isfinite(in->y) || !isfinite(in->z))
        return false;
    double scale = fmax(fabs(in->x), fmax(fabs(in->y), fabs(in->z)));
    if (scale == 0.0)
        return false;
    zrc_vec3 scaled = {in->x / scale, in->y / scale, in->z / scale};
    double inverse_length = 1.0 / sqrt(dot(scaled, scaled));
    *out = (zrc_vec3){scaled.x * inverse_length, scaled.y * inverse_length,
                      scaled.z * inverse_length};
    return true;
}

zhs_direction zhs_project(zrc_vec3 unit_tangent, zrc_vec3 unit_direction)
{
    zrc_vec3 transverse = cross(unit_tangent, unit_direction);
    double radial = sqrt(dot(transverse, transverse));
    return (zhs_direction){
        .theta = atan2(dot(unit_tangent, unit_direction), radial),
        .radial = fmin(1.0, radial),
        .transverse = transverse,
    };
}

double zhs_azimuth(zhs_direction incoming, zhs_direction outgoing)
{
    zrc_vec3 normal = cross(incoming.transverse, outgoing.transverse);
    double sine = sqrt(dot(normal, normal));
    double cosine = dot(incoming.transverse, outgoing.transverse);
    if (sine == 0.0 && cosine == 0.0)
        return 0.0;
    /* All azimuthal profiles are even, so only the separation magnitude matters. */
    return atan2(sine, cosine);
}
