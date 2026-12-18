/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifdef __clang__
#pragma STDC FP_CONTRACT OFF
#endif
#include "zdoor_internal.h"

static int zd_range(float v, float lo, float hi)
{
    return zd_finite(v) && v >= lo && v <= hi;
}

static int zd_kind_ok(zdoor_kind kind)
{
    return kind >= ZDOOR_HINGED && kind <= ZDOOR_DOUBLE_HINGED;
}

static int zd_lock_ok(zdoor_lock lock)
{
    return lock >= ZDOOR_UNLOCKED && lock <= ZDOOR_BROKEN;
}

static int zd_spec_size(const zdoor_span *s)
{
    return zd_range(s->width, 0.2f, 8.f) && zd_range(s->height, 0.2f, 8.f) &&
           zd_range(s->thick, 0.02f, 1.f);
}

static int zd_spec_motion(const zdoor_span *s, zdoor_kind kind)
{
    int hinged = kind == ZDOOR_HINGED || kind == ZDOOR_DOUBLE_HINGED;
    float hi = hinged ? 3.14159265f : 8.f;
    if (!zd_range(s->max_travel, 0.05f, hi))
        return 0;
    if (!zd_range(s->spring, 0.1f, 400.f) || !zd_range(s->damper, 0.f, 80.f))
        return 0;
    return zd_range(s->latch, 0.f, 0.25f) && zd_range(s->pass_u, 0.05f, 1.f);
}

static int zd_spec_rest(const zdoor_span *s)
{
    if (!zd_range(s->near_m, 0.f, 8.f) || !zd_range(s->hold_s, 0.f, 30.f))
        return 0;
    return zd_range(s->closed_db, 0.f, 80.f);
}

static int zd_pose_ok(const zdoor_pose *p)
{
    float d;
    if (!zd_finite3(p->hinge) || !zd_unit(p->axis))
        return 0;
    if (!zd_unit(p->closed) || !zd_unit(p->slide))
        return 0;
    d = zd_dot(p->axis, p->closed);
    if (d < 0.f)
        d = -d;
    return d < 0.02f;
}

void zd_note(zdoor_registry *r, uint32_t id, uint32_t bit)
{
    if (!bit)
        return;
    r->dirty |= bit;
    r->leaf[id].dirty |= bit;
    if (bit & ZDOOR_DIRTY_LIGHT)
        r->leaf[id].light_invalidate = 1;
}

zdoor_status zd_refresh(zdoor_registry *r, uint32_t id)
{
    zdoor_leaf *d = zd_leaf(r, id);
    int blocks, portal, nav;
    float db, light, cost;
    uint64_t sum;
    uint32_t bit = 0;
    if (!d)
        return ZDOOR_ERR_ID;
    blocks = d->blocks;
    portal = d->portal_open;
    nav = d->nav_passable;
    db = d->occlusion_db;
    light = d->light;
    cost = d->nav_cost;
    sum = d->record_sum;
    if (zd_project(r, id) != ZDOOR_OK)
        return ZDOOR_ERR_DEPEND;
    if (d->blocks != blocks)
        bit |= ZDOOR_DIRTY_COLLISION;
    if (d->portal_open != portal)
        bit |= ZDOOR_DIRTY_PORTAL;
    if (d->occlusion_db != db)
        bit |= ZDOOR_DIRTY_ACOUSTIC;
    if (d->nav_passable != nav || d->nav_cost != cost)
        bit |= ZDOOR_DIRTY_NAV;
    if (d->light != light)
        bit |= ZDOOR_DIRTY_LIGHT;
    if (d->record_sum != sum)
        bit |= ZDOOR_DIRTY_PERSIST;
    zd_note(r, id, bit);
    return ZDOOR_OK;
}

zdoor_status zdoor_init(zdoor_registry *r)
{
    if (!r)
        return ZDOOR_ERR_ARG;
    memset(r, 0, sizeof *r);
    return ZDOOR_OK;
}

zdoor_status zdoor_bind(zdoor_registry *r, zprt_graph *portals, znvm_mesh *nav,
                        znvm_search *search, znvm_route *route, zpers_slot *store)
{
    if (!r)
        return ZDOOR_ERR_ARG;
    r->portals = portals;
    r->nav = nav;
    r->search = search;
    r->route = route;
    r->store = store;
    return ZDOOR_OK;
}

static zdoor_status zd_reject_register(zdoor_registry *r, uint32_t id)
{
    memset(&r->leaf[id], 0, sizeof r->leaf[id]);
    r->count = id;
    return r->fault ? r->fault : ZDOOR_ERR_DEPEND;
}

zdoor_status zdoor_register(zdoor_registry *r, zdoor_kind kind, zdoor_lock lock,
                            const zdoor_span *spec, const zdoor_pose *pose,
                            uint32_t *id_out)
{
    uint32_t id;
    zdoor_leaf *d;
    if (!r || !spec || !pose || !id_out)
        return ZDOOR_ERR_ARG;
    if (r->count >= ZDOOR_MAX)
        return ZDOOR_ERR_FULL;
    if (!zd_kind_ok(kind) || !zd_lock_ok(lock))
        return ZDOOR_ERR_ARG;
    if (!zd_spec_size(spec) || !zd_spec_motion(spec, kind) || !zd_spec_rest(spec))
        return ZDOOR_ERR_ARG;
    if (!zd_pose_ok(pose))
        return ZDOOR_ERR_ARG;
    if (lock == ZDOOR_LOCKED && spec->key_id == 0)
        return ZDOOR_ERR_ARG;
    id = r->count;
    d = &r->leaf[id];
    memset(d, 0, sizeof *d);
    d->used = 1;
    d->kind = kind;
    d->lock = lock;
    d->spec = *spec;
    d->pose = *pose;
    d->health = 1.f;
    r->count = id + 1;
    if (zd_project(r, id) != ZDOOR_OK)
        return zd_reject_register(r, id);
    d->dirty = 0;
    d->light_invalidate = 0;
    *id_out = id;
    return ZDOOR_OK;
}

static zdoor_status zd_try_open(zdoor_leaf *d)
{
    if (d->lock != ZDOOR_UNLOCKED)
        return ZDOOR_ERR_DENIED;
    d->target_u = 1.f;
    return ZDOOR_OK;
}

static zdoor_status zd_try_close(zdoor_leaf *d)
{
    if (d->lock == ZDOOR_JAMMED || d->lock == ZDOOR_BROKEN)
        return ZDOOR_ERR_DENIED;
    d->target_u = 0.f;
    return ZDOOR_OK;
}

static zdoor_status zd_try_toggle(zdoor_leaf *d)
{
    if (d->target_u >= 0.5f)
        return zd_try_close(d);
    return zd_try_open(d);
}

static zdoor_status zd_try_unlock(zdoor_leaf *d, uint32_t key)
{
    if (d->lock == ZDOOR_JAMMED || d->lock == ZDOOR_BROKEN)
        return ZDOOR_ERR_DENIED;
    if (d->lock == ZDOOR_UNLOCKED)
        return ZDOOR_OK;
    if (key == 0 || key != d->spec.key_id)
        return ZDOOR_ERR_DENIED;
    d->lock = ZDOOR_UNLOCKED;
    return ZDOOR_OK;
}

static zdoor_status zd_try_lockcmd(zdoor_leaf *d)
{
    if (d->lock == ZDOOR_JAMMED || d->lock == ZDOOR_BROKEN || d->spec.key_id == 0)
        return ZDOOR_ERR_DENIED;
    d->lock = ZDOOR_LOCKED;
    return ZDOOR_OK;
}

static zdoor_status zd_after(zdoor_registry *r, uint32_t id, const zdoor_leaf *snap,
                             zdoor_status st)
{
    if (st != ZDOOR_OK)
        return st;
    st = zd_refresh(r, id);
    if (st != ZDOOR_OK)
        r->leaf[id] = *snap;
    return st;
}

zdoor_status zdoor_command(zdoor_registry *r, uint32_t id, zdoor_cmd cmd,
                           uint32_t key_id)
{
    zdoor_leaf *d = zd_leaf(r, id);
    zdoor_leaf snap;
    zdoor_status st = ZDOOR_ERR_ARG;
    if (!d)
        return r ? ZDOOR_ERR_ID : ZDOOR_ERR_ARG;
    snap = *d;
    if (cmd == ZDOOR_OPEN)
        st = zd_try_open(d);
    else if (cmd == ZDOOR_CLOSE)
        st = zd_try_close(d);
    else if (cmd == ZDOOR_TOGGLE)
        st = zd_try_toggle(d);
    else if (cmd == ZDOOR_UNLOCK)
        st = zd_try_unlock(d, key_id);
    else if (cmd == ZDOOR_LOCK)
        st = zd_try_lockcmd(d);
    return zd_after(r, id, &snap, st);
}

zdoor_status zdoor_set_lock(zdoor_registry *r, uint32_t id, zdoor_lock lock)
{
    zdoor_leaf *d = zd_leaf(r, id);
    zdoor_leaf snap;
    if (!d)
        return r ? ZDOOR_ERR_ID : ZDOOR_ERR_ARG;
    if (!zd_lock_ok(lock))
        return ZDOOR_ERR_ARG;
    if (lock == ZDOOR_LOCKED && d->spec.key_id == 0)
        return ZDOOR_ERR_DENIED;
    snap = *d;
    d->lock = lock;
    if (lock == ZDOOR_BROKEN)
        d->health = 0.f;
    return zd_after(r, id, &snap, ZDOOR_OK);
}

zdoor_status zdoor_damage(zdoor_registry *r, uint32_t id, float amount)
{
    zdoor_leaf *d = zd_leaf(r, id);
    zdoor_leaf snap;
    if (!d)
        return r ? ZDOOR_ERR_ID : ZDOOR_ERR_ARG;
    if (!zd_finite(amount) || amount < 0.f || amount > 10.f)
        return ZDOOR_ERR_ARG;
    snap = *d;
    d->health -= amount;
    if (d->health <= 0.f) {
        d->health = 0.f;
        d->lock = ZDOOR_BROKEN;
    } else if (d->health < 0.5f) {
        d->lock = ZDOOR_JAMMED;
    }
    return zd_after(r, id, &snap, ZDOOR_OK);
}

void zdoor_ack(zdoor_registry *r)
{
    uint32_t i;
    if (!r)
        return;
    r->dirty = 0;
    for (i = 0; i < r->count; ++i) {
        r->leaf[i].dirty = 0;
        r->leaf[i].light_invalidate = 0;
    }
}

uint64_t zdoor_digest(const zdoor_registry *r)
{
    uint64_t h = zd_fnv_init();
    uint32_t i;
    if (!r)
        return 0;
    for (i = 0; i < r->count; ++i) {
        const zdoor_leaf *d = &r->leaf[i];
        h = zd_fnv_u32(h, (uint32_t)d->kind);
        h = zd_fnv_u32(h, (uint32_t)d->lock);
        h = zd_fnv_f(h, d->open_u);
        h = zd_fnv_f(h, d->target_u);
        h = zd_fnv_f(h, d->health);
        h = zd_fnv_u32(h, (uint32_t)d->blocks);
        h = zd_fnv_u32(h, (uint32_t)d->portal_open);
        h = zd_fnv_u32(h, (uint32_t)d->nav_passable);
        h = zd_fnv_f(h, d->occlusion_db);
        h = zd_fnv_f(h, d->light);
        h = zd_fnv_f(h, d->nav_cost);
        h = zd_fnv_u32(h, (uint32_t)d->light_invalidate);
        h = zd_fnv_u64(h, d->record_sum);
    }
    return h;
}
