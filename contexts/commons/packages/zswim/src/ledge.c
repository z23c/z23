/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "swim_internal.h"
#include "zcollision/zcollision.h"

#include <math.h>

static bool reachable(struct zcol_capsule capsule, struct zcol_vec3 delta,
                      const struct zchar_aabb *box, const double feet[3],
                      double reach, double max_rise)
{
    double rise = box->max[1] - feet[1];
    if (rise <= 0.0 || rise > max_rise)
        return false;
    /* Clip distant faces in the local frame. Only the nearby part can meet
     * the sweep and the clip keeps float conversion independent of origin. */
    float lo[3], hi[3];
    for (int i = 0; i < 3; ++i) {
        double low = fmax(-reach, box->min[i] - feet[i]);
        double high = fmin(reach, box->max[i] - feet[i]);
        if (!(high > low))
            return false;
        lo[i] = (float)low;
        hi[i] = (float)high;
    }
    struct zcol_obb ledge = {
        .center = {(lo[0]+hi[0])*0.5f, (lo[1]+hi[1])*0.5f, (lo[2]+hi[2])*0.5f},
        .axes = {{1,0,0}, {0,1,0}, {0,0,1}},
        .half_extents = {(hi[0]-lo[0])*0.5f, (hi[1]-lo[1])*0.5f, (hi[2]-lo[2])*0.5f},
    };
    struct zcol_sweep hit;
    return zcol_sweep_capsule_obb(capsule, delta, &ledge, &hit) && hit.hit;
}

bool zswim_ledge_near(const struct zchar_controller *c,
                      const struct zchar_world *world, double yaw)
{
    if (c->radius > 1e4 || c->height > 1e4)
        return false;
    double reach = c->radius + 0.35;
    float r = (float)c->radius;
    struct zcol_capsule capsule = {{0,r,0}, {0,r,0}, r};
    struct zcol_vec3 delta = {(float)(0.35*sin(yaw)), 0, (float)(-0.35*cos(yaw))};
    double max_rise = fmin(0.65, c->height * 0.4);
    for (size_t i = 0; i < world->aabb_count; ++i)
        if (reachable(capsule, delta, &world->aabbs[i], c->position,
                      reach, max_rise))
            return true;
    return false;
}
