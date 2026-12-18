/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
/* Surface probing, capsule clearance, ground adhesion and step classification. */
#include "zcm_internal.h"

#include <string.h>

static const double k_up[3] = {0.0, 1.0, 0.0};

double zcm_clamp(double v, double lo, double hi)
{
    return v < lo ? lo : (v > hi ? hi : v);
}

double zcm_wrap(double a)
{
    double w = fmod(a + ZCM_PI, 2.0 * ZCM_PI);
    if (w < 0.0)
        w += 2.0 * ZCM_PI;
    return w - ZCM_PI;
}

bool zcm_bounded(double v)
{
    return isfinite(v) && fabs(v) <= ZCM_LIMIT;
}

bool zcm_bounded3(const double v[3])
{
    return zcm_bounded(v[0]) && zcm_bounded(v[1]) && zcm_bounded(v[2]);
}

void zcm_rotate_y(const double v[3], double angle, double out[3])
{
    double c = cos(angle);
    double s = sin(angle);
    out[0] = v[0] * c + v[2] * s;
    out[1] = v[1];
    out[2] = -v[0] * s + v[2] * c;
}

/* Forward is (sin heading, 0, cos heading); left is up x forward. */
void zcm_left_vector(double heading, double out[3])
{
    out[0] = cos(heading);
    out[1] = 0.0;
    out[2] = -sin(heading);
}

bool zcm_over_box(const struct zchar_aabb *box, double x, double z)
{
    return x >= box->min[0] && x <= box->max[0] && z >= box->min[2] &&
           z <= box->max[2];
}

static bool zcm_plane_ground(const struct zchar_plane *plane, double x, double z,
                             double normal[3], double *y)
{
    double length = hypot(hypot(plane->normal[0], plane->normal[1]),
                          plane->normal[2]);
    if (!(length >= 1e-9) || !zcm_bounded(plane->offset))
        return false;
    for (int i = 0; i < 3; ++i)
        normal[i] = plane->normal[i] / length;
    if (normal[1] <= 1e-6)
        return false;
    *y = (plane->offset / length - normal[0] * x - normal[2] * z) / normal[1];
    return isfinite(*y);
}

static bool zcm_in_range(double y, double lo, double hi)
{
    return y >= lo && y <= hi;
}

static void zcm_probe_planes(const struct zcm_world_view *view, double x,
                             double z, double lo, double hi,
                             struct zcm_surface_hit *hit)
{
    double normal[3];
    double y = 0.0;
    for (size_t i = 0; i < view->world.plane_count; ++i) {
        if (!zcm_plane_ground(&view->world.planes[i], x, z, normal, &y))
            continue;
        if (!zcm_in_range(y, lo, hi) || (hit->kind != ZCM_KIND_NONE && y <= hit->y))
            continue;
        hit->y = y;
        hit->kind = ZCM_KIND_PLANE;
        memcpy(hit->normal, normal, sizeof hit->normal);
    }
}

static void zcm_probe_boxes(const struct zcm_world_view *view, double x, double z,
                            double lo, double hi, struct zcm_surface_hit *hit)
{
    for (size_t i = 0; i < view->box_count; ++i) {
        const struct zchar_aabb *box = &view->boxes[i];
        if (!zcm_over_box(box, x, z) || !zcm_in_range(box->max[1], lo, hi))
            continue;
        if (hit->kind != ZCM_KIND_NONE && box->max[1] <= hit->y)
            continue;
        hit->y = box->max[1];
        hit->kind = (ptrdiff_t)i == view->platform ? ZCM_KIND_PLATFORM : ZCM_KIND_BOX;
        memcpy(hit->normal, k_up, sizeof hit->normal);
    }
}

/* Highest surface under (x, z) between ref_y - max_drop and ref_y + max_rise. */
bool zcm_probe(const struct zcm_world_view *view, double x, double z,
               double ref_y, double max_drop, double max_rise,
               struct zcm_surface_hit *hit)
{
    hit->kind = ZCM_KIND_NONE;
    if (!zcm_bounded(x) || !zcm_bounded(z) || !zcm_bounded(ref_y))
        return false;
    zcm_probe_planes(view, x, z, ref_y - max_drop, ref_y + max_rise, hit);
    zcm_probe_boxes(view, x, z, ref_y - max_drop, ref_y + max_rise, hit);
    return hit->kind != ZCM_KIND_NONE;
}


static double zcm_rect_gap(const struct zchar_aabb *box, double x, double z,
                           double *dx, double *dz)
{
    *dx = zcm_clamp(x, box->min[0], box->max[0]) - x;
    *dz = zcm_clamp(z, box->min[2], box->max[2]) - z;
    return hypot(*dx, *dz);
}

static bool zcm_step_box(const struct zchar_aabb *box, const struct zcm_state *s,
                         const double dir[2], double *dx, double *dz)
{
    const double *pos = s->body.position;
    double gap;
    if (fabs(box->max[1] - pos[1]) > ZCM_STEP_LEVEL || box->min[1] >= pos[1])
        return false;
    gap = zcm_rect_gap(box, pos[0], pos[2], dx, dz);
    if (gap <= 1e-6 || gap > s->config.radius + ZCM_STEP_MARGIN)
        return false;
    return *dx * dir[0] + *dz * dir[1] > ZCM_EPS;
}

/* A box whose top is level with the feet and lies ahead is a step being
 * climbed; returns its index or ZCM_NO_PLATFORM. */
ptrdiff_t zcm_step_index(const struct zcm_world_view *view,
                         const struct zcm_state *s, const double dir[2])
{
    double dx, dz;
    for (size_t i = 0; i < view->box_count; ++i) {
        if (zcm_step_box(&view->boxes[i], s, dir, &dx, &dz))
            return (ptrdiff_t)i;
    }
    return ZCM_NO_PLATFORM;
}

bool zcm_step_ahead(const struct zcm_world_view *view, const struct zcm_state *s,
                    const double dir[2])
{
    return zcm_step_index(view, s, dir) != ZCM_NO_PLATFORM;
}

/* Lift the body onto a climbable riser before the round capsule can touch
 * its edge, which the physics step would otherwise read as a steep slope. */
bool zcm_step_up(struct zcm_state *s, const struct zcm_world_view *view,
                 const double dir[2], bool jump, double speed, size_t *stepped)
{
    const double *pos = s->body.position;
    double dx, dz;
    *stepped = 0;
    if (jump || !s->grounded || speed <= ZCM_STOP_SPEED || s->body.velocity[1] > 0.1)
        return false;
    for (size_t i = 0; i < view->box_count; ++i) {
        const struct zchar_aabb *box = &view->boxes[i];
        double rise = box->max[1] - pos[1];
        double at[3] = {pos[0], box->max[1] + ZCM_EPS, pos[2]};
        if (rise <= 1e-3 || rise > s->config.max_step_height)
            continue;
        if (zcm_rect_gap(box, pos[0], pos[2], &dx, &dz) >
                s->config.radius + ZCM_STEP_MARGIN ||
            dx * dir[0] + dz * dir[1] <= ZCM_EPS)
            continue;
        if (zcm_capsule_penetration(view, &s->config, at) > 0.0)
            continue;
        s->body.position[1] = at[1];
        s->body.velocity[1] = 0.0;
        s->body.grounded = true;
        s->body.coyote_remaining = s->body.coyote_time;
        memcpy(s->body.ground_normal, k_up, sizeof s->body.ground_normal);
        memcpy(s->ground_normal, k_up, sizeof s->ground_normal);
        *stepped = i + 1;
        return true;
    }
    return false;
}

/* True when the next horizontal position is over a lower surface within the
 * snap range: the body is about to walk off an edge or down a slope. */
bool zcm_edge_ahead(const struct zcm_world_view *view, const struct zcm_state *s,
                    double dt)
{
    struct zcm_surface_hit hit;
    const double *pos = s->body.position;
    const double *v = s->body.velocity;
    if (hypot(v[0], v[2]) <= ZCM_STOP_SPEED || v[1] > 0.1)
        return false;
    if (!zcm_probe(view, pos[0] + v[0] * dt, pos[2] + v[2] * dt, pos[1],
                   s->config.snap_distance, ZCM_RISE, &hit))
        return false;
    return hit.y < pos[1] - 1e-3;
}

/* Swap a box out of the physics view while the body floats at its top. */
void zcm_view_exclude(struct zcm_world_view *view, size_t index,
                      struct zcm_exclusion *ex)
{
    ex->box = view->boxes[index];
    ex->index = index;
    ex->active = true;
    for (int k = 0; k < 3; ++k) {
        view->boxes[index].min[k] = 0.0;
        view->boxes[index].max[k] = 0.0;
    }
    view->boxes[index].min[1] = -1e9;
    view->boxes[index].max[1] = -1e9;
}

void zcm_view_include(struct zcm_world_view *view, const struct zcm_exclusion *ex)
{
    if (ex->active)
        view->boxes[ex->index] = ex->box;
}

static bool zcm_walkable(const struct zcm_surface_hit *hit, double max_slope_rad)
{
    return hit->normal[1] >= cos(max_slope_rad);
}

static enum zcm_surface zcm_classify(const struct zcm_surface_hit *hit,
                                     double slope, double max_slope)
{
    if (hit->kind == ZCM_KIND_PLATFORM)
        return ZCM_SURFACE_PLATFORM;
    if (hit->kind == ZCM_KIND_BOX)
        return ZCM_SURFACE_STAIR;
    if (hit->normal[1] < cos(max_slope))
        return ZCM_SURFACE_STEEP;
    return slope > ZCM_SLOPE_EPS ? ZCM_SURFACE_SLOPE : ZCM_SURFACE_FLAT;
}

/* Adhesion applies to a descending body that stands on, stood on, or has
 * reached a walkable surface. A jump is never pulled back down. */
static bool zcm_adhesion_allowed(const struct zcm_state *s,
                                 const struct zcm_adhere *a, double hit_y)
{
    if (a->jump || s->body.velocity[1] > 0.1)
        return false;
    return s->body.grounded || a->was_grounded || hit_y >= s->body.position[1] - ZCM_EPS;
}

/* Ground adhesion after the physics step: classify the support, pull a
 * descending body onto the surface within snap_distance, hold the lift of a
 * step being climbed until the capsule reaches the riser, and ride the round
 * capsule down step edges only as far as its clearance allows. */
void zcm_adhere(struct zcm_state *s, const struct zcm_world_view *view,
                const double dir[2], const struct zcm_adhere *a)
{
    struct zcm_surface_hit hit;
    double *pos = s->body.position;
    bool found = zcm_probe(view, pos[0], pos[2], pos[1], s->config.snap_distance,
                           ZCM_RISE, &hit);
    double slope = 0.0;
    s->on_platform = found && hit.kind == ZCM_KIND_PLATFORM;
    s->grounded = s->body.grounded;
    s->contact.surface = ZCM_SURFACE_NONE;
    s->contact.slope_rad = 0.0;
    if (!found)
        return;
    slope = acos(zcm_clamp(hit.normal[1], -1.0, 1.0));
    s->contact.slope_rad = slope;
    s->contact.surface = zcm_classify(&hit, slope, s->config.max_slope_rad);
    if (!zcm_walkable(&hit, s->config.max_slope_rad))
        return;
    if (!zcm_adhesion_allowed(s, a, hit.y))
        return;
    memcpy(s->ground_normal, hit.normal, sizeof s->ground_normal);
    memcpy(s->body.ground_normal, hit.normal, sizeof s->body.ground_normal);
    s->grounded = true;
    s->body.grounded = true;
    s->body.coyote_remaining = s->body.coyote_time;
    if (hit.y >= pos[1] - ZCM_EPS) {
        s->stepping = false;
        return;
    }
    if (a->speed > ZCM_STOP_SPEED && zcm_step_ahead(view, s, dir)) {
        pos[1] = fmax(a->hold_y, pos[1]);
        s->stepping = true;
    } else {
        pos[1] = zcm_snap_height(view, s, hit.y);
        s->stepping = pos[1] > hit.y + ZCM_EPS;
    }
    if (s->body.velocity[1] < 0.0)
        s->body.velocity[1] = 0.0;
    s->body.state = hypot(s->body.velocity[0], s->body.velocity[2]) > 0.05
                        ? ZCHAR_WALK
                        : ZCHAR_IDLE;
}

double zcm_air_height(const struct zcm_state *s, const struct zcm_world_view *view)
{
    struct zcm_surface_hit hit;
    const double *pos = s->body.position;
    if (s->grounded || !zcm_probe(view, pos[0], pos[2], pos[1], ZCM_AIR_PROBE, 0.0, &hit))
        return 0.0;
    return fmax(0.0, pos[1] - hit.y);
}
