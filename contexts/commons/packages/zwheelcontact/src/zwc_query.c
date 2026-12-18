/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zwc_internal.h"
#include "zcollision/zcollision.h"
#include <math.h>

void zwc_anchor(const struct zchassis_car *car, int index, double *bx, double *by)
{
    *bx = (index < 2 ? 0.5 : -0.5) * car->wheelbase;
    *by = (index % 2 ? -0.5 : 0.5) * car->track;
}

static bool pose_ok(const struct zwc_vehicle *v)
{
    return isfinite(v->chassis.x) && isfinite(v->chassis.y) && isfinite(v->z_height)
        && isfinite(v->chassis.heading) && isfinite(v->chassis.pitch)
        && isfinite(v->chassis.roll) && isfinite(v->chassis.vx) && isfinite(v->chassis.vy)
        && isfinite(v->vz) && isfinite(v->chassis.yaw_rate);
}

static unsigned char cell_surface(const struct zwc_terrain *t, double x, double z)
{
    const ztl_grid *g = t->grid;
    if (!t->surface || x < 0 || z < 0) return ZC_DRY;
    double u = x / g->spacing;
    double v = z / g->spacing;
    if (!isfinite(u) || !isfinite(v) || u < 0 || v < 0 || u >= g->cells || v >= g->cells)
        return ZC_DRY;
    unsigned i = (unsigned)u;
    unsigned j = (unsigned)v;
    unsigned char s = t->surface[(size_t)j * g->cells + i];
    return s <= ZC_ICE ? s : (unsigned char)ZC_DRY;
}

static void hub_pose(const struct zchassis_car *car, const struct zwc_vehicle *v,
                     int index, double *x, double *y, double *z, double *bx, double *by)
{
    zwc_anchor(car, index, bx, by);
    double cp = cos(v->chassis.pitch), sp = sin(v->chassis.pitch);
    double cr = cos(v->chassis.roll), sr = sin(v->chassis.roll);
    double ch = cos(v->chassis.heading), sh = sin(v->chassis.heading);
    double fx = *bx * cp;
    double ly = *by * cr;
    *x = v->chassis.x + fx * ch - ly * sh;
    *z = v->chassis.y + fx * sh + ly * ch;
    *y = v->z_height - car->cg_height + car->radius + *bx * sp + *by * sr;
}

static double expected_ground(const struct zchassis_car *car, const struct zwc_vehicle *v,
                              double bx, double by)
{
    return v->z_height - car->cg_height + bx * sin(v->chassis.pitch) + by * sin(v->chassis.roll);
}

static bool sample_patch(const ztl_grid *g, double x, double z, ztl_surface *s, ztl_hit *hit)
{
    if (!ztl_sample(g, x, z, s) || !isfinite(s->height) || !isfinite(s->normal.y))
        return false;
    ztl_vec origin = {x, s->height + 30.0, z};
    ztl_vec down = {0, -1, 0};
    ztl_result ray = ztl_ray(g, origin, down, 60.0, hit);
    if (ray == ZTL_HIT && isfinite(hit->t)) {
        double y = origin.y - hit->t;
        if (isfinite(y) && fabs(y - s->height) < 1.0) s->height = y;
    }
    return isfinite(s->height);
}

static bool sweep_hub(const struct zchassis_car *car, double x, double y, double z,
                      double height, double spacing, struct zcol_sweep *out)
{
    struct zcol_sphere sphere = {{(float)x, (float)y, (float)z}, (float)car->radius};
    float gx = (float)(floor(x / spacing) * spacing);
    float gz = (float)(floor(z / spacing) * spacing);
    struct zcol_aabb box = {{gx, -100.f, gz}, {gx + (float)spacing, (float)height, gz + (float)spacing}};
    struct zcol_vec3 delta = {0.f, (float)(-(car->travel + car->radius + 0.5)), 0.f};
    return zcol_sweep_sphere_aabb(sphere, delta, box, out) && out->hit;
}

static double rise_rate(const struct zwc_vehicle *v, const struct zwc_wheel *w,
                        double bx, double by)
{
    double ch = cos(v->chassis.heading), sh = sin(v->chassis.heading);
    double ub = v->chassis.vx - by * v->chassis.yaw_rate;
    double vb = v->chassis.vy + bx * v->chassis.yaw_rate;
    double dh = 0;
    if (w->ny > 0.25)
        dh = (-w->nx / w->ny) * (ub * ch - vb * sh) + (-w->nz / w->ny) * (ub * sh + vb * ch);
    double dex = v->vz + bx * cos(v->chassis.pitch) * v->chassis.pitch_rate
        + by * cos(v->chassis.roll) * v->chassis.roll_rate;
    return dh - dex;
}

static void fill_wheel(const struct zwc_terrain *t, const struct zwc_vehicle *v,
                       int index, struct zwc_wheel *w)
{
    double bx, by, hx, hy, hz;
    ztl_surface surf;
    ztl_hit hit;
    struct zcol_sweep sweep;
    *w = (struct zwc_wheel){0};
    hub_pose(&v->car, v, index, &hx, &hy, &hz, &bx, &by);
    w->x = hx;
    w->y = hy;
    w->z = hz;
    w->surface = cell_surface(t, hx, hz);
    if (!sample_patch(t->grid, hx, hz, &surf, &hit)) return;
    w->height = surf.height;
    w->nx = surf.normal.x;
    w->ny = surf.normal.y;
    w->nz = surf.normal.z;
    w->compression = w->height - expected_ground(&v->car, v, bx, by);
    w->compression_rate = rise_rate(v, w, bx, by);
    w->sweep_hit = sweep_hub(&v->car, hx, hy, hz, w->height, t->grid->spacing, &sweep);
    w->grounded = w->ny > 0.35 && w->compression > -v->car.travel;
}

bool zwc_query_wheels(const struct zwc_terrain *terrain, const struct zwc_vehicle *vehicle,
                      struct zwc_wheel out[ZWC_WHEELS])
{
    if (!terrain || !terrain->grid || !vehicle || !out || !pose_ok(vehicle)) return false;
    for (int i = 0; i < ZWC_WHEELS; ++i)
        fill_wheel(terrain, vehicle, i, &out[i]);
    return true;
}
