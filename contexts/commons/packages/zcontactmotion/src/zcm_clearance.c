/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
/* Capsule clearance against the world: the deepest overlap at a candidate
 * position and the lowest clear height above a floor, used for ground
 * adhesion down step edges and for step-up clearance tests. */
#include "zcm_internal.h"
static double zcm_box_penetration(const struct zcm_config *cfg,
                                  const struct zchar_aabb *box,
                                  const double at[3])
{
    double low = at[1] + cfg->radius;
    double high = at[1] + cfg->height - cfg->radius;
    double segment_y, closest_y, dx, dy, dz, distance;
    if (low > box->max[1]) {
        segment_y = low;
        closest_y = box->max[1];
    } else if (high < box->min[1]) {
        segment_y = high;
        closest_y = box->min[1];
    } else {
        segment_y = zcm_clamp(low, box->min[1], box->max[1]);
        closest_y = segment_y;
    }
    dx = at[0] - zcm_clamp(at[0], box->min[0], box->max[0]);
    dy = segment_y - closest_y;
    dz = at[2] - zcm_clamp(at[2], box->min[2], box->max[2]);
    distance = hypot(dx, hypot(dy, dz));
    if (distance <= 1e-9)
        return cfg->radius;
    return cfg->radius - distance;
}

static double zcm_plane_penetration(const struct zcm_config *cfg,
                                    const struct zchar_plane *plane,
                                    const double at[3])
{
    double normal[3];
    double length = hypot(hypot(plane->normal[0], plane->normal[1]),
                          plane->normal[2]);
    double along, offset;
    if (!(length >= 1e-9) || !zcm_bounded(plane->offset))
        return -cfg->radius;
    for (int i = 0; i < 3; ++i)
        normal[i] = plane->normal[i] / length;
    offset = plane->offset / length;
    along = normal[0] * at[0] + normal[1] * (at[1] + cfg->radius) + normal[2] * at[2];
    if (normal[1] < 0.0)
        along += (cfg->height - 2.0 * cfg->radius) * normal[1];
    return cfg->radius - (along - offset);
}

/* Deepest capsule overlap at a candidate position; positive means inside. */
double zcm_capsule_penetration(const struct zcm_world_view *view,
                                      const struct zcm_config *cfg,
                                      const double at[3])
{
    double deepest = -cfg->radius;
    for (size_t i = 0; i < view->world.plane_count; ++i)
        deepest = fmax(deepest, zcm_plane_penetration(cfg, &view->world.planes[i], at));
    for (size_t i = 0; i < view->box_count; ++i)
        deepest = fmax(deepest, zcm_box_penetration(cfg, &view->boxes[i], at));
    return deepest;
}

/* Lowest clear height between floor_y and the current feet height. */
double zcm_snap_height(const struct zcm_world_view *view,
                              const struct zcm_state *s, double floor_y)
{
    double at[3] = {s->body.position[0], floor_y, s->body.position[2]};
    double top = s->body.position[1];
    const struct zcm_config *cfg = &s->config;
    if (zcm_capsule_penetration(view, cfg, at) <= 0.0)
        return floor_y;
    at[1] = top;
    if (zcm_capsule_penetration(view, cfg, at) > 0.0)
        return top;
    for (int i = 0; i < 16; ++i) {
        at[1] = 0.5 * (floor_y + top);
        if (zcm_capsule_penetration(view, cfg, at) <= 0.0)
            top = at[1];
        else
            floor_y = at[1];
    }
    return top;
}
