/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifdef __clang__
#pragma STDC FP_CONTRACT OFF
#endif
#include "zdoor_internal.h"

#include <math.h>

static struct zcol_vec3 zd_renorm(struct zcol_vec3 v)
{
    int n;
    for (n = 0; n < 2; ++n) {
        float l2 = zd_dot(v, v);
        float s = 0.5f * (3.f - l2);
        v.x *= s;
        v.y *= s;
        v.z *= s;
    }
    return v;
}

static struct zcol_vec3 zd_spin(struct zcol_vec3 v, struct zcol_vec3 axis, float angle)
{
    struct zcol_vec3 t;
    float s = (float)sin((double)angle);
    float c = (float)cos((double)angle);
    float along;
    float vx, vy, vz;
    if (angle == 0.f)
        return v;
    t = zd_cross(axis, v);
    along = zd_dot(axis, v) * (1.f - c);
    vx = v.x * c + t.x * s + axis.x * along;
    vy = v.y * c + t.y * s + axis.y * along;
    vz = v.z * c + t.z * s + axis.z * along;
    v.x = vx;
    v.y = vy;
    v.z = vz;
    return zd_renorm(v);
}

static int zd_axes(const zdoor_leaf *d, int which, struct zcol_vec3 *origin,
                   struct zcol_vec3 *x, struct zcol_vec3 *y, struct zcol_vec3 *z,
                   float *leaf_w)
{
    float angle = d->open_u * d->spec.max_travel;
    int hinged = d->kind == ZDOOR_HINGED || d->kind == ZDOOR_DOUBLE_HINGED;
    *y = d->pose.axis;
    *x = d->pose.closed;
    *origin = d->pose.hinge;
    *leaf_w = d->spec.width;
    if (d->kind == ZDOOR_DOUBLE_HINGED) {
        *leaf_w *= 0.5f;
        if (which) {
            *origin = zd_mad(*origin, d->pose.closed, d->spec.width);
            x->x = -x->x;
            x->y = -x->y;
            x->z = -x->z;
            angle = -angle;
        }
    }
    *z = zd_cross(*x, *y);
    if (!zd_unit(*x) || !zd_unit(*y) || !zd_unit(*z))
        return 0;
    if (hinged) {
        *x = zd_spin(*x, *y, angle);
        *z = zd_spin(*z, *y, angle);
    } else {
        float shift = d->open_u * d->spec.max_travel;
        *origin = zd_mad(*origin, d->pose.slide, shift);
    }
    return zd_unit(*x) && zd_unit(*z);
}

int zd_panel(const zdoor_leaf *d, int which, struct zcol_obb *box)
{
    struct zcol_vec3 origin, x, y, z;
    float leaf_w;
    if (which < 0 || which > 1)
        return 0;
    if (!zd_axes(d, which, &origin, &x, &y, &z, &leaf_w))
        return 0;
    box->axes[0] = x;
    box->axes[1] = y;
    box->axes[2] = z;
    box->half_extents.x = leaf_w * 0.5f;
    box->half_extents.y = d->spec.height * 0.5f;
    box->half_extents.z = d->spec.thick * 0.5f;
    box->center = zd_mad(origin, x, box->half_extents.x);
    box->center = zd_mad(box->center, y, box->half_extents.y);
    return box->half_extents.x > 0.f && box->half_extents.z > 0.f;
}

static void zd_enclose(struct zcol_aabb *box, struct zcol_vec3 p, int first)
{
    if (first) {
        box->min = p;
        box->max = p;
        return;
    }
    if (p.x < box->min.x)
        box->min.x = p.x;
    if (p.y < box->min.y)
        box->min.y = p.y;
    if (p.z < box->min.z)
        box->min.z = p.z;
    if (p.x > box->max.x)
        box->max.x = p.x;
    if (p.y > box->max.y)
        box->max.y = p.y;
    if (p.z > box->max.z)
        box->max.z = p.z;
}

int zd_hole(const zdoor_leaf *d, struct zcol_aabb *out)
{
    struct zcol_vec3 x, y, z, center;
    float hw, hh, ht;
    int i;
    if (!d || !out)
        return 0;
    x = d->pose.closed;
    y = d->pose.axis;
    z = zd_cross(x, y);
    if (!zd_unit(x) || !zd_unit(y) || !zd_unit(z))
        return 0;
    hw = d->spec.width * 0.5f;
    hh = d->spec.height * 0.5f;
    ht = d->spec.thick * 0.5f;
    center = zd_mad(d->pose.hinge, x, hw);
    center = zd_mad(center, y, hh);
    for (i = 0; i < 8; ++i) {
        struct zcol_vec3 p = center;
        p = zd_mad(p, x, (i & 1) ? hw : -hw);
        p = zd_mad(p, y, (i & 2) ? hh : -hh);
        p = zd_mad(p, z, (i & 4) ? ht : -ht);
        zd_enclose(out, p, i == 0);
    }
    return 1;
}

static float zd_mean_db(const double *g, float cap)
{
    double sum = 0.0;
    int i;
    float db;
    for (i = 0; i < ZACO_BANDS; ++i)
        sum += g[i];
    sum /= (double)ZACO_BANDS;
    if (!(sum > 0.0))
        return cap;
    db = (float)(-10.0 * log10(sum));
    if (!zd_finite(db) || !(db > 0.f))
        return 0.f;
    return db > cap ? cap : db;
}

static int zd_sound(zdoor_leaf *d)
{
    zaco_portal door;
    zaco_path path;
    zaco_point source, listener;
    double gains[ZACO_BANDS];
    uint64_t digest = 0;
    int i;
    memset(&door, 0, sizeof door);
    door.y_min = 0.0;
    door.y_max = d->spec.height;
    door.z_min = 0.0;
    door.z_max = d->spec.width;
    door.aperture = d->open_u;
    for (i = 0; i < ZACO_BANDS; ++i)
        door.wall_gain.band[i] = 0.125;
    source = (zaco_point){-1.0, d->spec.height * 0.5, d->spec.width * 0.5};
    listener = (zaco_point){1.0, d->spec.height * 0.5, d->spec.width * 0.5};
    if (!zaco_propagate(&door, source, listener, &path))
        return 0;
    for (i = 0; i < ZACO_BANDS; ++i)
        gains[i] = path.gain.band[i];
    d->occlusion_db = zd_mean_db(gains, d->spec.closed_db);
    return zaco_digest(gains, ZACO_BANDS, &digest);
}

static int zd_portal(zdoor_registry *r, zdoor_leaf *d)
{
    int open = d->open_u >= d->spec.pass_u;
    d->portal_open = open;
    if (!r->portals)
        return 1;
    return zprt_set_portal_open(r->portals, d->spec.portal_id, open) == ZPRT_OK;
}

static void zd_fill_tile(znvm_tile *tile, int tx, int ty)
{
    double x0 = (double)tx * (double)ZNVM_SIDE;
    double y0 = (double)ty * (double)ZNVM_SIDE;
    memset(tile, 0, sizeof *tile);
    tile->tx = tx;
    tile->ty = ty;
    tile->count = 1;
    tile->poly[0].count = 4;
    tile->poly[0].v[0] = (znvm_vec){x0, y0};
    tile->poly[0].v[1] = (znvm_vec){x0 + (double)ZNVM_SIDE, y0};
    tile->poly[0].v[2] = (znvm_vec){x0 + (double)ZNVM_SIDE, y0 + (double)ZNVM_SIDE};
    tile->poly[0].v[3] = (znvm_vec){x0, y0 + (double)ZNVM_SIDE};
}

static int zd_link(znvm_mesh *mesh, int tx, int ty)
{
    znvm_tile tile;
    zd_fill_tile(&tile, tx, ty);
    return znvm_attach(mesh, &tile) == ZNVM_OK;
}

static int zd_nav(zdoor_registry *r, zdoor_leaf *d, uint32_t id)
{
    int pass = d->open_u >= d->spec.pass_u;
    d->nav_passable = pass;
    d->nav_cost = pass ? (1.f + (1.f - d->open_u)) : 64.f;
    if (!r->nav)
        return 1;
    if (!r->search || !r->route || id >= ZNVM_GRID)
        return 0;
    if (!d->home_linked) {
        if (!zd_link(r->nav, 0, (int)id))
            return 0;
        d->home_linked = 1;
    }
    if (pass && !d->far_linked) {
        if (!zd_link(r->nav, 1, (int)id))
            return 0;
        d->far_linked = 1;
    } else if (!pass && d->far_linked) {
        if (znvm_detach(r->nav, 1, (int)id) != ZNVM_OK)
            return 0;
        d->far_linked = 0;
    }
    if (!pass)
        return 1;
    {
        znvm_vec start = {8.0, (double)id * (double)ZNVM_SIDE + 8.0};
        znvm_vec goal = {24.0, (double)id * (double)ZNVM_SIDE + 8.0};
        return znvm_path(r->nav, start, goal, r->search, r->route) == ZNVM_OK;
    }
}

static void zd_unhost(zdoor_registry *r, const zdoor_leaf *was, const zdoor_leaf *now,
                      uint32_t id)
{
    if (r->portals && was->portal_open != now->portal_open)
        zprt_set_portal_open(r->portals, was->spec.portal_id, was->portal_open);
    if (!r->nav)
        return;
    if (now->home_linked && !was->home_linked)
        znvm_detach(r->nav, 0, (int)id);
    if (now->far_linked && !was->far_linked)
        znvm_detach(r->nav, 1, (int)id);
    else if (was->far_linked && !now->far_linked)
        zd_link(r->nav, 1, (int)id);
}

static int zd_six(const zdoor_leaf *d, uint32_t id)
{
    int pass = d->open_u >= d->spec.pass_u;
    if (d->blocks != (d->open_u < d->spec.pass_u) || d->portal_open != pass)
        return 0;
    if (d->nav_passable != pass || d->light != d->open_u)
        return 0;
    if (!zd_finite(d->occlusion_db) || !zd_finite(d->nav_cost))
        return 0;
    return d->record_sum == zd_record_sum(d, id);
}

zdoor_status zd_project(zdoor_registry *r, uint32_t id)
{
    zdoor_leaf *d = zd_leaf(r, id);
    zdoor_leaf was;
    int ok;
    if (!d)
        return ZDOOR_ERR_ID;
    was = *d;
    r->fault = ZDOOR_OK;
    ok = zd_sound(d) && zd_portal(r, d) && zd_nav(r, d, id);
    if (ok) {
        d->blocks = d->open_u < d->spec.pass_u;
        d->light = d->open_u;
        d->record_sum = zd_record_sum(d, id);
        ok = zd_six(d, id);
    }
    if (ok)
        return ZDOOR_OK;
    zd_unhost(r, &was, d, id);
    *d = was;
    r->fault = ZDOOR_ERR_DEPEND;
    return ZDOOR_ERR_DEPEND;
}

void zd_rewind(zdoor_registry *r, const zdoor_leaf *snap)
{
    uint32_t i;
    for (i = 0; i < r->count; ++i) {
        if (r->leaf[i].used)
            zd_unhost(r, &snap[i], &r->leaf[i], i);
        r->leaf[i] = snap[i];
    }
}
