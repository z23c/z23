/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifdef __clang__
#pragma STDC FP_CONTRACT OFF
#endif
#include "zdoor_internal.h"

static int zd_frozen(const zdoor_leaf *d)
{
    return d->lock == ZDOOR_JAMMED || d->lock == ZDOOR_BROKEN;
}

static int zd_aabb_ok(struct zcol_aabb a)
{
    if (!zd_finite3(a.min) || !zd_finite3(a.max))
        return 0;
    return a.min.x <= a.max.x && a.min.y <= a.max.y && a.min.z <= a.max.z;
}

static void zd_grow(struct zcol_aabb *b, float m)
{
    b->min.x -= m;
    b->min.y -= m;
    b->min.z -= m;
    b->max.x += m;
    b->max.y += m;
    b->max.z += m;
}

static int zd_hit_actor(const zdoor_registry *r, struct zcol_aabb box)
{
    uint32_t i;
    for (i = 0; i < r->actor_n; ++i) {
        struct zcol_contact c;
        if (zcol_aabb_test(box, r->actor[i], &c) && c.hit)
            return 1;
    }
    return 0;
}

static void zd_auto(zdoor_registry *r, zdoor_leaf *d, float dt)
{
    struct zcol_aabb hole;
    if (zd_frozen(d) || !zd_hole(d, &hole))
        return;
    zd_grow(&hole, d->spec.near_m);
    if (zd_hit_actor(r, hole)) {
        d->target_u = 1.f;
        d->hold_left = d->spec.hold_s;
        return;
    }
    if (d->hold_left > 0.f) {
        d->hold_left -= dt;
        if (d->hold_left < 0.f)
            d->hold_left = 0.f;
        d->target_u = 1.f;
        return;
    }
    d->target_u = 0.f;
}

static int zd_pinched(zdoor_registry *r, const zdoor_leaf *d)
{
    struct zcol_aabb hole;
    if (!zd_hole(d, &hole))
        return 0;
    return zd_hit_actor(r, hole);
}

static void zd_integrate(zdoor_leaf *d, float dt)
{
    float err = d->target_u - d->open_u;
    float acc = d->spec.spring * err - d->spec.damper * d->vel;
    float ad;
    d->vel += acc * dt;
    if (d->vel > 3.f)
        d->vel = 3.f;
    if (d->vel < -3.f)
        d->vel = -3.f;
    d->open_u += d->vel * dt;
    if (d->open_u < 0.f) {
        d->open_u = 0.f;
        d->vel = 0.f;
    }
    if (d->open_u > 1.f) {
        d->open_u = 1.f;
        d->vel = 0.f;
    }
    ad = err < 0.f ? -err : err;
    if (ad < d->spec.latch) {
        d->open_u = d->target_u;
        d->vel = 0.f;
    }
}

static void zd_move(zdoor_registry *r, zdoor_leaf *d, float dt)
{
    if (d->kind == ZDOOR_AUTOMATIC)
        zd_auto(r, d, dt);
    if (zd_frozen(d)) {
        d->vel = 0.f;
        return;
    }
    if (d->lock == ZDOOR_LOCKED && d->target_u > d->open_u)
        d->target_u = d->open_u;
    if (d->target_u < d->open_u && zd_pinched(r, d)) {
        d->vel = 0.f;
        return;
    }
    zd_integrate(d, dt);
}

zdoor_status zdoor_push_actor(zdoor_registry *r, struct zcol_aabb body)
{
    if (!r)
        return ZDOOR_ERR_ARG;
    if (!zd_aabb_ok(body))
        return ZDOOR_ERR_ARG;
    if (r->actor_n >= ZDOOR_ACTORS)
        return ZDOOR_ERR_FULL;
    r->actor[r->actor_n++] = body;
    return ZDOOR_OK;
}

zdoor_status zdoor_step(zdoor_registry *r, float dt)
{
    zdoor_leaf snap[ZDOOR_MAX];
    uint32_t dirty;
    uint32_t i;
    if (!r || !zd_finite(dt) || dt <= 0.f || dt > 0.25f)
        return ZDOOR_ERR_ARG;
    dirty = r->dirty;
    for (i = 0; i < r->count; ++i)
        snap[i] = r->leaf[i];
    for (i = 0; i < r->count; ++i) {
        if (!r->leaf[i].used)
            continue;
        zd_move(r, &r->leaf[i], dt);
        if (zd_refresh(r, i) != ZDOOR_OK) {
            r->dirty = dirty;
            zd_rewind(r, snap);
            r->fault = ZDOOR_ERR_DEPEND;
            return ZDOOR_ERR_DEPEND;
        }
    }
    r->actor_n = 0;
    return ZDOOR_OK;
}

static int zd_sweep(const zdoor_leaf *d, int capsule, struct zcol_sphere sphere,
                    struct zcol_capsule cap, struct zcol_vec3 delta, int *blocked)
{
    int leaves = d->kind == ZDOOR_DOUBLE_HINGED ? 2 : 1;
    int i;
    *blocked = 0;
    for (i = 0; i < leaves; ++i) {
        struct zcol_obb box;
        struct zcol_sweep sweep;
        int hit;
        if (!zd_panel(d, i, &box))
            return 0;
        memset(&sweep, 0, sizeof sweep);
        if (capsule)
            hit = zcol_sweep_capsule_obb(cap, delta, &box, &sweep) && sweep.hit;
        else
            hit = zcol_sweep_sphere_obb(sphere, delta, &box, &sweep) && sweep.hit;
        if (hit)
            *blocked = 1;
    }
    return 1;
}

static zdoor_status zd_block(const zdoor_leaf *d, int built, int blocked, int *hit)
{
    if (!built && d->open_u < d->spec.pass_u)
        return ZDOOR_ERR_DEPEND;
    if (built && d->open_u < d->spec.pass_u)
        *hit = blocked;
    return ZDOOR_OK;
}

zdoor_status zdoor_read(const zdoor_registry *r, uint32_t id, zdoor_view *out)
{
    const zdoor_leaf *d = zd_leaf_c(r, id);
    int hinged;
    if (!d || !out)
        return r && out ? ZDOOR_ERR_ID : ZDOOR_ERR_ARG;
    memset(out, 0, sizeof *out);
    out->open_u = d->open_u;
    out->target_u = d->target_u;
    out->health = d->health;
    out->lock = d->lock;
    out->kind = d->kind;
    out->occlusion_db = d->occlusion_db;
    out->light_transmittance = d->light;
    out->nav_cost = d->nav_cost;
    out->blocks = d->blocks;
    out->portal_open = d->portal_open;
    out->nav_passable = d->nav_passable;
    out->light_invalidate = d->light_invalidate;
    out->record_sum = d->record_sum;
    out->dirty = d->dirty;
    hinged = d->kind == ZDOOR_HINGED || d->kind == ZDOOR_DOUBLE_HINGED;
    if (hinged)
        out->angle_rad = d->open_u * d->spec.max_travel;
    else
        out->slide_m = d->open_u * d->spec.max_travel;
    return ZDOOR_OK;
}

zdoor_status zdoor_blocks_ray(const zdoor_registry *r, uint32_t id,
                              struct zcol_vec3 origin, struct zcol_vec3 delta, int *hit)
{
    const zdoor_leaf *d = zd_leaf_c(r, id);
    struct zcol_sphere sphere;
    struct zcol_capsule unused;
    int blocked = 0;
    int built;
    if (hit)
        *hit = 0;
    if (!d || !hit)
        return r && hit ? ZDOOR_ERR_ID : ZDOOR_ERR_ARG;
    if (!zd_finite3(origin) || !zd_finite3(delta))
        return ZDOOR_ERR_ARG;
    memset(&unused, 0, sizeof unused);
    sphere.center = origin;
    sphere.radius = 0.05f;
    built = zd_sweep(d, 0, sphere, unused, delta, &blocked);
    return zd_block(d, built, blocked, hit);
}

zdoor_status zdoor_blocks_capsule(const zdoor_registry *r, uint32_t id,
                                  struct zcol_capsule cap, struct zcol_vec3 delta, int *hit)
{
    const zdoor_leaf *d = zd_leaf_c(r, id);
    struct zcol_sphere unused;
    int blocked = 0;
    int built;
    if (hit)
        *hit = 0;
    if (!d || !hit)
        return r && hit ? ZDOOR_ERR_ID : ZDOOR_ERR_ARG;
    if (!zd_finite3(cap.a) || !zd_finite3(cap.b) || !zd_finite3(delta))
        return ZDOOR_ERR_ARG;
    if (!(cap.radius > 0.f) || !zd_finite(cap.radius))
        return ZDOOR_ERR_ARG;
    memset(&unused, 0, sizeof unused);
    built = zd_sweep(d, 1, unused, cap, delta, &blocked);
    return zd_block(d, built, blocked, hit);
}
