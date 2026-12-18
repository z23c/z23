/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
/* Moving-platform integration: validation, world assembly and carry. */
#include "zcm_internal.h"

#include <string.h>

bool zcm_platform_ok(const struct zcm_platform *p)
{
    if (!p || !p->active)
        return true;
    if (!zcm_bounded3(p->position) || !zcm_bounded3(p->delta_pos) ||
        !zcm_bounded(p->yaw_rate))
        return false;
    if (!zcm_bounded3(p->bounds.min) || !zcm_bounded3(p->bounds.max))
        return false;
    for (int i = 0; i < 3; ++i) {
        if (p->bounds.min[i] > p->bounds.max[i])
            return false;
    }
    return true;
}

/* Collect the static boxes and append the platform box shifted by `shift`
 * multiples of its tick translation (0 for the starting pose, 1 for the end). */
bool zcm_view_build(struct zcm_world_view *view, const struct zchar_world *world,
                    const struct zcm_platform *platform, double shift)
{
    if (!world || world->aabb_count > ZCM_MAX_STATIC_AABBS ||
        world->plane_count > ZCHAR_MAX_OBSTACLES)
        return false;
    if ((world->aabb_count && !world->aabbs) || (world->plane_count && !world->planes))
        return false;
    size_t count = world->aabb_count;
    for (size_t i = 0; i < count; ++i)
        view->boxes[i] = world->aabbs[i];
    view->platform = ZCM_NO_PLATFORM;
    if (platform && platform->active) {
        struct zchar_aabb *box = &view->boxes[count];
        *box = platform->bounds;
        for (int i = 0; i < 3; ++i) {
            box->min[i] += shift * platform->delta_pos[i];
            box->max[i] += shift * platform->delta_pos[i];
        }
        view->platform = (ptrdiff_t)count;
        ++count;
    }
    view->box_count = count;
    view->world.aabbs = view->boxes;
    view->world.aabb_count = count;
    view->world.planes = world->planes;
    view->world.plane_count = world->plane_count;
    return true;
}

/* Riding when the capsule axis stands on the platform top at its starting pose. */
bool zcm_riding(const struct zcm_state *s, const struct zcm_world_view *view)
{
    const struct zchar_aabb *box;
    const double *pos = s->body.position;
    double rise;
    if (view->platform == ZCM_NO_PLATFORM)
        return false;
    box = &view->boxes[view->platform];
    rise = box->max[1] - pos[1];
    return zcm_over_box(box, pos[0], pos[2]) && rise <= ZCM_EPS &&
           rise >= -s->config.snap_distance;
}

/* End-of-tick point velocity: translation plus yaw about the translated pivot. */
void zcm_platform_velocity(const struct zcm_platform *p, const double at[3],
                           double dt, double out[3])
{
    for (int i = 0; i < 3; ++i)
        out[i] = p->delta_pos[i] / dt;
    double pivot_x = p->position[0] + p->delta_pos[0];
    double pivot_z = p->position[2] + p->delta_pos[2];
    out[0] += p->yaw_rate * (at[2] - pivot_z);
    out[2] -= p->yaw_rate * (at[0] - pivot_x);
}

/* Displacement the platform imparts to the body over the tick: translation
 * plus the rotation of the body offset about the pivot. */
void zcm_carry_compute(struct zcm_carry *carry, const struct zcm_state *s,
                       const struct zcm_platform *p, double dt)
{
    double offset[3], rotated[3];
    memset(carry, 0, sizeof *carry);
    carry->riding = true;
    carry->yaw = p->yaw_rate * dt;
    for (int i = 0; i < 3; ++i)
        offset[i] = s->body.position[i] - p->position[i];
    zcm_rotate_y(offset, carry->yaw, rotated);
    for (int i = 0; i < 3; ++i)
        carry->delta[i] = p->delta_pos[i] + rotated[i] - offset[i];
}

static void zcm_carry_point(double point[3], const struct zcm_platform *p, double yaw)
{
    double offset[3], rotated[3];
    for (int i = 0; i < 3; ++i)
        offset[i] = point[i] - p->position[i];
    zcm_rotate_y(offset, yaw, rotated);
    for (int i = 0; i < 3; ++i)
        point[i] = p->position[i] + p->delta_pos[i] + rotated[i];
}

/* Move the body, heading and planted feet with the platform. */
void zcm_carry_apply(struct zcm_state *s, const struct zcm_carry *carry,
                     const struct zcm_platform *p)
{
    for (int i = 0; i < 3; ++i)
        s->body.position[i] += carry->delta[i];
    s->heading = zcm_wrap(s->heading + carry->yaw);
    for (int foot = 0; foot < 2; ++foot) {
        zcm_carry_point(s->plant[foot], p, carry->yaw);
        zcm_carry_point(s->swing_from[foot], p, carry->yaw);
        zcm_carry_point(s->swing_to[foot], p, carry->yaw);
    }
}
