/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"
#include <math.h>

static bool boxes_valid(const struct zchar_world *world)
{
    for (size_t i = 0; i < world->aabb_count; ++i) {
        for (unsigned j = 0; j < 3; ++j) {
            const struct zchar_aabb *box = &world->aabbs[i];
            if (!zsb_between(box->min[j], -1e12, box->max[j]) ||
                !zsb_between(box->max[j], -1e12, 1e12))
                return false;
        }
    }
    return true;
}

bool zsb_world_valid(const struct zchar_world *world)
{
    if (!world)
        return true;
    if (world->aabb_count > ZCHAR_MAX_OBSTACLES || world->plane_count > ZCHAR_MAX_OBSTACLES)
        return false;
    if ((world->aabb_count && !world->aabbs) || (world->plane_count && !world->planes)
        || !boxes_valid(world))
        return false;
    for (size_t i = 0; i < world->plane_count; ++i) {
        const struct zchar_plane *plane = &world->planes[i];
        zsb_vec normal = {plane->normal[0], plane->normal[1], plane->normal[2]};
        if (!zsb_vec_valid(normal, 1e12) || zsb_length(normal) == 0.0
            || !zsb_between(plane->offset, -1e12, 1e12))
            return false;
    }
    return true;
}

/* Minkowski expansion of the obstacle by the standing character AABB.
 * Open intervals permit resting contact with the floor or a wall. */
static bool box_blocks(const struct zchar_aabb *box, const struct zsb_actor *actor,
                       zsb_vec start, zsb_vec end)
{
    double low = 0.0, high = 1.0;
    const double a[] = {start.x, start.y, start.z};
    const double b[] = {end.x, end.y, end.z};
    const double r = actor->capsule_radius;
    const double below[] = {r, actor->capsule_height, r};
    const double above[] = {r, 0, r};
    for (unsigned i = 0; i < 3; ++i) {
        double min = box->min[i] - below[i], max = box->max[i] + above[i];
        double delta = b[i] - a[i];
        if (delta == 0.0) {
            if (a[i] <= min || a[i] >= max)
                return false;
        } else {
            double first = (min - a[i]) / delta, last = (max - a[i]) / delta;
            low = fmax(low, fmin(first, last));
            high = fmin(high, fmax(first, last));
        }
    }
    return low < high;
}

static bool plane_blocks(const struct zchar_plane *plane, const struct zsb_actor *actor,
                         zsb_vec start, zsb_vec end)
{
    zsb_vec n = {plane->normal[0], plane->normal[1], plane->normal[2]};
    double r = actor->capsule_radius;
    double support = r * (fabs(n.x) + fabs(n.z)) - fmin(0.0, n.y * actor->capsule_height);
    return fmin(zsb_dot(n, start), zsb_dot(n, end)) - support < plane->offset;
}

bool zsb_clear(const struct zchar_world *world, const struct zsb_actor *actor,
               zsb_vec start, zsb_vec end)
{
    if (!world)
        return true;
    for (size_t i = 0; i < world->aabb_count; ++i) {
        if (box_blocks(&world->aabbs[i], actor, start, end))
            return false;
    }
    for (size_t i = 0; i < world->plane_count; ++i) {
        if (plane_blocks(&world->planes[i], actor, start, end))
            return false;
    }
    return true;
}
