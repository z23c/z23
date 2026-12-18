/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"
#include <string.h>

static bool valid_scale(const zwe_transform *t)
{
    return t->scale[0] > ZGIZMO_SCALE_EPS &&
           t->scale[1] > ZGIZMO_SCALE_EPS &&
           t->scale[2] > ZGIZMO_SCALE_EPS;
}

bool zg_ready(const zgizmo *g)
{
    return g && g->world && g->entries && g->capacity && g->count <= g->capacity;
}

enum zcontract_err zgizmo_init(zgizmo *g, zwe_world *w, zgizmo_entry *entries, size_t cap)
{
    if (!g || !w || !entries || !cap || cap > SIZE_MAX / sizeof *entries)
        return ZCONTRACT_INVALID_ARG;
    *g = (zgizmo){.world = w, .entries = entries, .capacity = cap};
    return ZCONTRACT_OK;
}

bool zg_settings_ok(const zgizmo_settings *s)
{
    return s && (unsigned)s->tool <= ZGIZMO_SCALE && (unsigned)s->space <= ZGIZMO_LOCAL &&
           (unsigned)s->pivot <= ZGIZMO_CUSTOM && zg_finite(s->custom_pivot) &&
           isfinite(s->snap_step) && s->snap_step >= 0 &&
           isfinite(s->visual_scale) && s->visual_scale > 0;
}

static bool compose(zwe_transform *world, const zwe_transform *local)
{
    for (unsigned i = 0; i < 3; ++i) {
        world->scale[i] *= local->scale[i];
        if (!isfinite(world->scale[i]) || world->scale[i] <= 0)
            return false;
    }
    zg_qproduct(world->quaternion, local->quaternion, world->quaternion);
    return zwe_transform_valid(world);
}

static bool append_local(zwe_transform *world, const zwe_transform *local)
{
    double scaled[3];
    for (unsigned i = 0; i < 3; ++i)
        scaled[i] = world->scale[i] * local->position[i];
    zg_store(world->position, zg_add(zg_vec(world->position),
             zg_qrotate(world->quaternion, zg_vec(scaled))));
    return compose(world, local);
}

static const zwe_transform *desired(const zgizmo *g, zwe_handle h)
{
    if (g) {
        for (size_t i = 0; i < g->count; ++i) {
            if (g->entries[i].entity == h)
                return &g->entries[i].next_world;
        }
    }
    return NULL;
}

/* Find the nearest selected ancestor, then compose local TRS from that
 * ancestor downwards. A bounded second walk avoids recursion and stack
 * storage proportional to hierarchy depth. */
static enum zcontract_err ancestry(const zwe_world *w, zwe_handle h, const zgizmo *g,
                                    zwe_transform *world, uint32_t *depth)
{
    for (; h; ++*depth) {
        if (*depth >= w->entity_cap)
            return ZCONTRACT_CORRUPT;
        const zwe_entity *entity = zwe_world_get(w, h);
        if (!entity)
            return ZCONTRACT_STALE_HANDLE;
        const zwe_transform *replacement = desired(g, h);
        if (replacement) {
            *world = *replacement;
            return ZCONTRACT_OK;
        }
        h = entity->parent;
    }
    return ZCONTRACT_OK;
}

enum zcontract_err zg_world(const zwe_world *w, zwe_handle h, const zgizmo *g,
                             zwe_transform *out)
{
    zwe_transform world = zwe_transform_identity();
    uint32_t depth = 0;
    enum zcontract_err err = ancestry(w, h, g, &world, &depth);
    if (err != ZCONTRACT_OK)
        return err;
    while (depth) {
        zwe_handle current = h;
        for (uint32_t i = 1; i < depth; ++i)
            current = zwe_world_get(w, current)->parent;
        const zwe_transform *local = &zwe_world_get(w, current)->transform;
        if (!zwe_transform_valid(local) || !append_local(&world, local))
            return ZCONTRACT_OUT_OF_RANGE;
        --depth;
    }
    *out = world;
    return ZCONTRACT_OK;
}

static enum zcontract_err selection_pose(const zgizmo *g, const zgizmo_settings *s,
                                          zgizmo_vec3 *pivot, zwe_transform *active)
{
    if (!g->count)
        return ZCONTRACT_NOT_FOUND;
    enum zcontract_err err = zg_world(g->world, g->active, NULL, active);
    if (err != ZCONTRACT_OK)
        return err;
    zgizmo_vec3 mean = {0};
    for (size_t i = 0; i < g->count; ++i) {
        zwe_transform object;
        err = zg_world(g->world, g->entries[i].entity, NULL, &object);
        if (err != ZCONTRACT_OK)
            return err;
        if (!valid_scale(&object))
            return ZCONTRACT_OUT_OF_RANGE;
        mean = zg_add(mean, zg_mul(zg_vec(object.position), 1.0 / (double)g->count));
    }
    if (s->pivot == ZGIZMO_ACTIVE)
        mean = zg_vec(active->position);
    if (s->pivot == ZGIZMO_CUSTOM)
        mean = s->custom_pivot;
    if (!zg_finite(mean))
        return ZCONTRACT_OUT_OF_RANGE;
    *pivot = mean;
    return ZCONTRACT_OK;
}

enum zcontract_err zgizmo_pivot(const zgizmo *g, const zgizmo_settings *s, zgizmo_vec3 *out)
{
    if (!zg_ready(g) || !zg_settings_ok(s) || !out)
        return ZCONTRACT_INVALID_ARG;
    zwe_transform active;
    return selection_pose(g, s, out, &active);
}

static bool camera_axes(const double inv[16], zgizmo_vec3 *facing, zgizmo_vec3 *diagonal)
{
    zgizmo_vec3 right, up;
    zgizmo_ray center;
    if (!zg_ray(inv, (zgizmo_cursor){0}, &center) ||
        !zg_unproject(inv, (zgizmo_cursor){1, 0}, -1, &right) ||
        !zg_unproject(inv, (zgizmo_cursor){0, 1}, -1, &up) ||
        !zg_unit(zg_sub(right, center.origin), &right) ||
        !zg_unit(zg_sub(up, center.origin), &up))
        return false;
    *facing = zg_mul(center.direction, -1);
    return zg_unit(zg_add(right, up), diagonal);
}

enum zcontract_err zg_make_frame(const zgizmo *g, const zgizmo_settings *s,
                                 const zgizmo_camera *c, const double inv[16], zg_frame *f)
{
    zwe_transform active;
    enum zcontract_err err = selection_pose(g, s, &f->pivot, &active);
    if (err != ZCONTRACT_OK)
        return err;
    if (!camera_axes(inv, &f->facing, &f->uniform_axis))
        return ZCONTRACT_INVALID_ARG;
    zgizmo_vec3 from_eye = zg_sub(f->pivot, c->eye);
    f->size = s->visual_scale * zg_length(from_eye) * tan(c->vertical_fov / 2);
    f->eye = c->eye;
    zgizmo_vec3 extent = {fabs(f->pivot.x) + 2 * f->size, fabs(f->pivot.y) + 2 * f->size,
                         fabs(f->pivot.z) + 2 * f->size};
    if (!(f->size > 0) || !zg_finite(extent) || zg_dot(from_eye, f->facing) >= 0)
        return ZCONTRACT_OUT_OF_RANGE;
    f->axis[0] = (zgizmo_vec3){1, 0, 0};
    f->axis[1] = (zgizmo_vec3){0, 1, 0};
    f->axis[2] = (zgizmo_vec3){0, 0, 1};
    if (s->space == ZGIZMO_LOCAL) {
        for (unsigned i = 0; i < 3; ++i)
            f->axis[i] = zg_qrotate(active.quaternion, f->axis[i]);
    }
    return ZCONTRACT_OK;
}

enum zcontract_err zgizmo_preview(const zgizmo *g, size_t index, zwe_handle *h, zwe_transform *out)
{
    if (!zg_ready(g) || !h || !out)
        return ZCONTRACT_INVALID_ARG;
    if (g->phase != ZGIZMO_DRAGGING)
        return ZCONTRACT_DENIED;
    if (index >= g->count)
        return ZCONTRACT_OUT_OF_RANGE;
    *h = g->entries[index].entity;
    *out = g->entries[index].preview;
    return ZCONTRACT_OK;
}

static bool transform_changed(const zgizmo_entry *e)
{
    return memcmp(e->before.position, e->preview.position, sizeof e->before.position) ||
           memcmp(e->before.quaternion, e->preview.quaternion, sizeof e->before.quaternion) ||
           memcmp(e->before.scale, e->preview.scale, sizeof e->before.scale);
}

zwe_status zgizmo_commit(zgizmo *g)
{
    if (!zg_ready(g))
        return ZWE_INVALID_ARGUMENT;
    if (g->phase != ZGIZMO_DRAGGING)
        return ZWE_NOT_ACTIVE;
    if (zwe_world_digest(g->world) != g->baseline)
        return ZWE_INVALID_STATE;
    zwe_status status = zwe_tx_begin(g->world);
    if (status != ZWE_OK)
        return status;
    for (size_t i = 0; status == ZWE_OK && i < g->count; ++i) {
        const zgizmo_entry *e = &g->entries[i];
        if (transform_changed(e)) {
            zwe_op op = {.type = ZWE_SET_TRANSFORM, .entity = e->entity, .transform = e->preview};
            status = zwe_tx_add(g->world, &op, NULL);
        }
    }
    if (status == ZWE_OK)
        status = zwe_tx_commit(g->world);
    if (status != ZWE_OK)
        zwe_tx_abort(g->world);
    if (status == ZWE_OK || status == ZWE_EMPTY)
        g->phase = ZGIZMO_COMMITTED;
    return status;
}

enum zcontract_err zgizmo_cancel(zgizmo *g)
{
    if (!zg_ready(g))
        return ZCONTRACT_INVALID_ARG;
    if (g->phase != ZGIZMO_DRAGGING)
        return ZCONTRACT_DENIED;
    g->phase = ZGIZMO_CANCELLED;
    g->handle = ZGIZMO_NONE;
    return ZCONTRACT_OK;
}
