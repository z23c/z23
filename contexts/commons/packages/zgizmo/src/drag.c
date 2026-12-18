/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"
#include <string.h>

typedef struct {
    zgizmo_vec3 translation, radial;
    double rotation[4], factor, angle;
    bool identity;
} drag_delta;

static zgizmo_vec3 ray_at(zgizmo_ray ray, double depth)
{
    return zg_add(ray.origin, zg_mul(ray.direction, depth));
}

static bool ring_radial(const zg_frame *f, zgizmo_ray ray, zgizmo_vec3 axis, zgizmo_vec3 *out)
{
    double depth;
    zgizmo_vec3 offset = zg_sub(ray.origin, f->pivot);
    if (fabs(zg_dot(zg_sub(f->eye, f->pivot), axis)) > 0.08 * f->size) {
        if (!zg_plane(ray, f->pivot, axis, &depth))
            return false;
        return zg_unit(zg_sub(ray_at(ray, depth), f->pivot), out);
    }
    /* In a grazing view, intersect the ray projected into the ring plane
     * with its circle. Use the near side, with a tangent extension. */
    zgizmo_vec3 origin = zg_sub(offset, zg_mul(axis, zg_dot(offset, axis)));
    zgizmo_vec3 direction = zg_sub(ray.direction, zg_mul(axis, zg_dot(ray.direction, axis)));
    if (!zg_unit(direction, &direction))
        return false;
    double nearest = -zg_dot(origin, direction);
    zgizmo_vec3 closest = zg_add(origin, zg_mul(direction, nearest));
    double radius = 0.88 * f->size;
    double ratio = zg_length(closest) / radius;
    depth = fmax(0, nearest - radius * sqrt(fmax(0, 1 - ratio * ratio)));
    return zg_unit(zg_add(origin, zg_mul(direction, depth)), out);
}

static bool trackball_radial(const zg_frame *f, zgizmo_ray ray, zgizmo_vec3 *out)
{
    double depth;
    if (!zg_plane(ray, f->pivot, f->facing, &depth))
        return false;
    zgizmo_vec3 point = zg_mul(zg_sub(ray_at(ray, depth), f->pivot), 1 / (0.58 * f->size));
    double length = zg_length(point);
    if (length >= 1)
        return zg_unit(point, out);
    return zg_unit(zg_add(point, zg_mul(f->facing, sqrt(fmax(0, 1 - length * length)))), out);
}

zg_frame zg_drag_frame(const zgizmo *g)
{
    return (zg_frame){.pivot = g->pivot, .axis = {g->axis[0], g->axis[1], g->axis[2]},
                      .facing = g->facing, .uniform_axis = g->uniform_axis,
                      .eye = g->camera.eye, .size = g->size};
}

bool zg_drag_sample(const zg_frame *f, zgizmo_tool tool, zgizmo_handle h,
                    zgizmo_ray ray, zgizmo_vec3 *out)
{
    if (tool == ZGIZMO_ROTATE) {
        if (h == ZGIZMO_TRACKBALL)
            return trackball_radial(f, ray, out);
        return ring_radial(f, ray, f->axis[h - ZGIZMO_X], out);
    }
    double depth, position;
    if (h >= ZGIZMO_XY && h <= ZGIZMO_YZ) {
        zgizmo_vec3 frame[3];
        zg_plane_axes(f->axis, h, frame);
        if (!zg_plane(ray, f->pivot, frame[2], &depth))
            return false;
        *out = zg_sub(ray_at(ray, depth), f->pivot);
        return zg_finite(*out);
    }
    zgizmo_vec3 axis = h == ZGIZMO_UNIFORM ? f->uniform_axis : f->axis[h - ZGIZMO_X];
    if (!zg_line(ray, f->pivot, axis, &position, &depth) || depth < 0)
        return false;
    *out = zg_mul(axis, position);
    return zg_finite(*out);
}

static bool positive_scale(const zwe_transform *t)
{
    return t->scale[0] > ZGIZMO_SCALE_EPS && t->scale[1] > ZGIZMO_SCALE_EPS &&
           t->scale[2] > ZGIZMO_SCALE_EPS;
}

static enum zcontract_err capture_entries(zgizmo *g)
{
    for (size_t i = 0; i < g->count; ++i) {
        zgizmo_entry *e = &g->entries[i];
        const zwe_entity *object = zwe_world_get(g->world, e->entity);
        if (!object)
            return ZCONTRACT_STALE_HANDLE;
        if (!positive_scale(&object->transform))
            return ZCONTRACT_OUT_OF_RANGE;
        enum zcontract_err err = zg_world(g->world, e->entity, NULL, &e->start_world);
        if (err != ZCONTRACT_OK)
            return err;
        e->parent = object->parent;
        e->before = object->transform;
        e->preview = e->before;
    }
    return ZCONTRACT_OK;
}

enum zcontract_err zgizmo_begin(zgizmo *g, const zgizmo_settings *s, const zgizmo_camera *c,
                                zgizmo_cursor cursor)
{
    double inv[16];
    zgizmo_ray ray;
    if (!zg_ready(g) || !zg_settings_ok(s) || !zg_inverse(c, inv) || !zg_ray(inv, cursor, &ray))
        return ZCONTRACT_INVALID_ARG;
    if (g->phase == ZGIZMO_DRAGGING || g->world->tx_active)
        return ZCONTRACT_DENIED;
    zg_frame f;
    enum zcontract_err err = zg_make_frame(g, s, c, inv, &f);
    if (err != ZCONTRACT_OK)
        return err;
    zgizmo trial = *g;
    trial.handle = zg_hit(&f, s->tool, ray);
    if (trial.handle == ZGIZMO_NONE)
        return ZCONTRACT_NOT_FOUND;
    trial.settings = *s;
    trial.camera = *c;
    trial.pivot = f.pivot;
    memcpy(trial.axis, f.axis, sizeof trial.axis);
    trial.facing = f.facing;
    trial.uniform_axis = f.uniform_axis;
    trial.size = f.size;
    if (!zg_drag_sample(&f, s->tool, trial.handle, ray, &trial.anchor))
        return ZCONTRACT_OUT_OF_RANGE;
    if (s->tool == ZGIZMO_SCALE && zg_length(trial.anchor) < 0.05 * trial.size)
        return ZCONTRACT_OUT_OF_RANGE;
    err = capture_entries(&trial);
    if (err != ZCONTRACT_OK)
        return err;
    trial.radial = trial.anchor;
    trial.angle = 0;
    trial.baseline = zwe_world_digest(g->world);
    trial.phase = ZGIZMO_DRAGGING;
    *g = trial;
    return ZCONTRACT_OK;
}

static double snapped(double value, double step)
{
    return step > 0 ? value - remainder(value, step) : value;
}

static zgizmo_vec3 translation(const zgizmo *g, zgizmo_vec3 sample)
{
    zgizmo_vec3 axis[3] = {0};
    unsigned count = 1;
    if (g->handle >= ZGIZMO_XY) {
        zg_plane_axes(g->axis, g->handle, axis);
        count = 2;
    } else {
        axis[0] = g->axis[g->handle - ZGIZMO_X];
    }
    zgizmo_vec3 result = {0};
    zgizmo_vec3 movement = zg_sub(sample, g->anchor);
    for (unsigned i = 0; i < count; ++i) {
        double amount = zg_dot(movement, axis[i]);
        double pivot = zg_dot(g->pivot, axis[i]);
        if (amount != 0 && g->settings.snap_step > 0)
            amount = snapped(pivot + amount, g->settings.snap_step) - pivot;
        result = zg_add(result, zg_mul(axis[i], amount));
    }
    return result;
}

static double scale_floor(const zgizmo *g)
{
    double floor = 0;
    double minimum = nextafter(ZGIZMO_SCALE_EPS, INFINITY);
    for (size_t i = 0; i < g->count; ++i) {
        const zgizmo_entry *e = &g->entries[i];
        for (unsigned j = 0; j < 3; ++j) {
            double base = fmin(e->before.scale[j], e->start_world.scale[j]);
            floor = fmax(floor, nextafter(minimum / base, INFINITY));
        }
    }
    return fmin(1, floor);
}

static zgizmo_vec3 perpendicular(zgizmo_vec3 v)
{
    zgizmo_vec3 seed = fabs(v.x) < 0.8 ? (zgizmo_vec3){1, 0, 0} : (zgizmo_vec3){0, 1, 0};
    zgizmo_vec3 axis;
    zg_unit(zg_cross(v, seed), &axis);
    return axis;
}

static void rotation(const zgizmo *g, zgizmo_vec3 sample, drag_delta *delta)
{
    bool trackball = g->handle == ZGIZMO_TRACKBALL;
    zgizmo_vec3 from = trackball ? g->anchor : g->radial;
    zgizmo_vec3 cross = zg_cross(from, sample), axis;
    double cosine = zg_dot(from, sample);
    double angle;
    if (trackball) {
        angle = atan2(zg_length(cross), cosine);
        if (!zg_unit(cross, &axis))
            axis = perpendicular(from);
    } else {
        axis = g->axis[g->handle - ZGIZMO_X];
        angle = g->angle + atan2(zg_dot(cross, axis), cosine);
    }
    delta->angle = angle;
    delta->radial = sample;
    angle = snapped(angle, g->settings.snap_step);
    delta->identity = angle == 0;
    zg_store(delta->rotation, zg_mul(axis, sin(angle / 2)));
    delta->rotation[3] = cos(angle / 2);
}

static drag_delta make_delta(const zgizmo *g, zgizmo_vec3 sample)
{
    drag_delta delta = {.factor = 1, .rotation = {0, 0, 0, 1}};
    switch (g->settings.tool) {
    case ZGIZMO_TRANSLATE:
        delta.translation = translation(g, sample);
        delta.identity = zg_length(delta.translation) == 0;
        break;
    case ZGIZMO_ROTATE:
        rotation(g, sample, &delta);
        break;
    case ZGIZMO_SCALE: {
        zgizmo_vec3 direction;
        zg_unit(g->anchor, &direction);
        double amount = zg_dot(zg_sub(sample, g->anchor), direction) / zg_length(g->anchor);
        double factor = 1 + snapped(amount, g->settings.snap_step);
        delta.factor = isfinite(factor) ? fmax(scale_floor(g), factor) : factor;
        delta.identity = delta.factor == 1;
        break;
    }
    }
    return delta;
}

static zgizmo_vec3 stretch(const zgizmo *g, zgizmo_vec3 point, double factor)
{
    if (g->handle == ZGIZMO_UNIFORM)
        return zg_mul(point, factor);
    zgizmo_vec3 axis = g->axis[g->handle - ZGIZMO_X];
    zgizmo_vec3 along = zg_mul(axis, zg_dot(axis, point));
    return zg_add(zg_sub(point, along), zg_mul(along, factor));
}

static void stretch_scale(const zgizmo *g, zwe_transform *out, double factor)
{
    if (g->handle == ZGIZMO_UNIFORM) {
        for (unsigned i = 0; i < 3; ++i)
            out->scale[i] *= factor;
        return;
    }
    zgizmo_vec3 axis = g->axis[g->handle - ZGIZMO_X];
    const zgizmo_vec3 basis[] = {{1, 0, 0}, {0, 1, 0}, {0, 0, 1}};
    for (unsigned i = 0; i < 3; ++i) {
        zgizmo_vec3 direction = zg_qrotate(out->quaternion, basis[i]);
        double parallel = zg_dot(direction, axis);
        double perpendicular = zg_length(zg_sub(direction, zg_mul(axis, parallel)));
        out->scale[i] *= hypot(perpendicular, parallel * factor);
    }
}

static bool world_preview(const zgizmo *g, const drag_delta *delta, zgizmo_entry *e)
{
    zwe_transform out = e->start_world;
    zgizmo_vec3 pos = zg_vec(out.position);
    zgizmo_vec3 offset = zg_sub(pos, g->pivot);
    switch (g->settings.tool) {
    case ZGIZMO_TRANSLATE:
        pos = zg_add(pos, delta->translation);
        break;
    case ZGIZMO_ROTATE:
        pos = zg_add(g->pivot, zg_qrotate(delta->rotation, offset));
        zg_qproduct(delta->rotation, out.quaternion, out.quaternion);
        break;
    case ZGIZMO_SCALE:
        pos = zg_add(g->pivot, stretch(g, offset, delta->factor));
        stretch_scale(g, &out, delta->factor);
        break;
    }
    zg_store(out.position, pos);
    e->next_world = out;
    return zwe_transform_valid(&out) && positive_scale(&out);
}

static enum zcontract_err local_preview(const zgizmo *g, zgizmo_entry *e)
{
    zwe_transform parent;
    enum zcontract_err err = zg_world(g->world, e->parent, g, &parent);
    if (err != ZCONTRACT_OK)
        return err;
    const zwe_transform *world = &e->next_world;
    zwe_transform out = e->before;
    double inverse[] = {-parent.quaternion[0], -parent.quaternion[1],
                        -parent.quaternion[2], parent.quaternion[3]};
    zgizmo_vec3 offset = zg_sub(zg_vec(world->position), zg_vec(parent.position));
    zg_store(out.position, zg_qrotate(inverse, offset));
    for (unsigned i = 0; i < 3; ++i) {
        out.position[i] /= parent.scale[i];
        if (g->settings.tool == ZGIZMO_SCALE)
            out.scale[i] = world->scale[i] / parent.scale[i];
    }
    if (g->settings.tool == ZGIZMO_ROTATE)
        zg_qproduct(inverse, world->quaternion, out.quaternion);
    if (!zwe_transform_valid(&out) || !positive_scale(&out))
        return ZCONTRACT_OUT_OF_RANGE;
    e->next_local = out;
    return ZCONTRACT_OK;
}

static enum zcontract_err stage_preview(zgizmo *g, const drag_delta *delta)
{
    if (delta->identity) {
        for (size_t i = 0; i < g->count; ++i)
            g->entries[i].preview = g->entries[i].before;
        return ZCONTRACT_OK;
    }
    for (size_t i = 0; i < g->count; ++i) {
        if (!world_preview(g, delta, &g->entries[i]))
            return ZCONTRACT_OUT_OF_RANGE;
    }
    for (size_t i = 0; i < g->count; ++i) {
        enum zcontract_err err = local_preview(g, &g->entries[i]);
        if (err != ZCONTRACT_OK)
            return err;
    }
    for (size_t i = 0; i < g->count; ++i)
        g->entries[i].preview = g->entries[i].next_local;
    return ZCONTRACT_OK;
}

enum zcontract_err zgizmo_update(zgizmo *g, zgizmo_cursor cursor)
{
    if (!zg_ready(g) || !isfinite(cursor.x) || !isfinite(cursor.y))
        return ZCONTRACT_INVALID_ARG;
    if (g->phase != ZGIZMO_DRAGGING || zwe_world_digest(g->world) != g->baseline)
        return ZCONTRACT_DENIED;
    zgizmo_ray ray;
    double inv[16];
    zgizmo_vec3 sample;
    if (!zg_inverse(&g->camera, inv) || !zg_ray(inv, cursor, &ray))
        return ZCONTRACT_INVALID_ARG;
    zg_frame frame = zg_drag_frame(g);
    if (!zg_drag_sample(&frame, g->settings.tool, g->handle, ray, &sample))
        return ZCONTRACT_OUT_OF_RANGE;
    drag_delta delta = make_delta(g, sample);
    enum zcontract_err err = stage_preview(g, &delta);
    if (err == ZCONTRACT_OK) {
        g->angle = delta.angle;
        g->radial = delta.radial;
    }
    return err;
}
