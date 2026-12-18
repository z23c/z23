/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zimpostor_internal.h"

bool zimp_unit(zimp_vec v, zimp_vec *out)
{
    if (!zimp_finite(v))
        return false;
    double scale = fmax(fabs(v.x), fmax(fabs(v.y), fabs(v.z)));
    if (scale == 0)
        return false;
    v = (zimp_vec){v.x/scale, v.y/scale, v.z/scale};
    double inv_len = 1 / sqrt(zimp_dot(v, v));
    *out = zimp_add_scaled((zimp_vec){0}, v, inv_len);
    return true;
}

bool zimp_overlap(const void *a, size_t as, const void *b, size_t bs)
{
    uintptr_t x = (uintptr_t)a;
    uintptr_t y = (uintptr_t)b;
    return x <= y ? y - x < as : x - y < bs;
}

zimp_basis zimp_basis_from_dir(zimp_vec dir)
{
    zimp_vec right;
    if (!zimp_unit((zimp_vec){dir.z, 0, -dir.x}, &right))
        right = (zimp_vec){1, 0, 0};
    zimp_vec up = {dir.y*right.z, dir.z*right.x - dir.x*right.z, -dir.y*right.x};
    return (zimp_basis){right, up, dir};
}

static bool zimp_camera_valid(const zins_view *camera)
{
    return zimp_finite((zimp_vec){camera->x, camera->y, camera->z}) &&
           isfinite(camera->near_z) && camera->near_z > 0 &&
           isfinite(camera->focal_pixels) && camera->focal_pixels > 0;
}

enum zcontract_err zimp_make_billboard(zins_sphere bounds, const zins_view *camera,
                                       double fade_near, double fade_far,
                                       zins_geometry quad, uint32_t instance,
                                       zimp_billboard *out)
{
    zimp_vec center = {bounds.x, bounds.y, bounds.z};
    if (!camera || !out || zimp_overlap(camera, sizeof *camera, out, sizeof *out) ||
        !zimp_camera_valid(camera) || !zimp_finite(center) ||
        !isfinite(bounds.radius) || bounds.radius <= 0 ||
        !isfinite(fade_near) || fade_near < 0 ||
        !isfinite(fade_far) || fade_far <= fade_near || quad.index_count != 6)
        return ZCONTRACT_INVALID_ARG;

    zimp_vec offset = {camera->x - center.x, camera->y - center.y, camera->z - center.z};
    zimp_vec dir;
    if (!zimp_unit(offset, &dir))
        return ZCONTRACT_INVALID_ARG;
    zimp_basis b = zimp_basis_from_dir(dir);
    double distance = sqrt(zimp_dot(offset, offset));
    double t = (zimp_clamp(distance, fade_near, fade_far) - fade_near) /
               (fade_far - fade_near);
    double fade = t*t*(3 - 2*t);
    *out = (zimp_billboard){
        .right = b.right, .up = b.up, .forward = b.forward,
        .diameter_pixels = 2.0*bounds.radius*camera->focal_pixels /
                           fmax(-offset.z, camera->near_z),
        .impostor_weight = fade,
        .draw = {quad.index_count, fade > 0, quad.first_index, quad.vertex_offset, instance}
    };
    return ZCONTRACT_OK;
}
