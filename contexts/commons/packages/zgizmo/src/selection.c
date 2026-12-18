/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

static size_t find_entry(const zgizmo *g, zwe_handle h)
{
    size_t i = 0;
    while (i < g->count && g->entries[i].entity != h)
        ++i;
    return i;
}

static void selection_changed(zgizmo *g)
{
    g->phase = ZGIZMO_IDLE;
    g->handle = ZGIZMO_NONE;
}

enum zcontract_err zgizmo_select(zgizmo *g, zwe_handle h, bool toggle)
{
    if (!zg_ready(g))
        return ZCONTRACT_INVALID_ARG;
    if (g->phase == ZGIZMO_DRAGGING)
        return ZCONTRACT_DENIED;
    if (h && !zwe_world_get(g->world, h))
        return ZCONTRACT_STALE_HANDLE;
    if (!toggle) {
        g->count = 0;
        g->active = ZWE_ROOT;
    }
    if (!h) {
        selection_changed(g);
        return ZCONTRACT_OK;
    }
    size_t i = find_entry(g, h);
    if (i < g->count) {
        --g->count;
        for (; i < g->count; ++i)
            g->entries[i].entity = g->entries[i + 1].entity;
        if (g->active == h)
            g->active = g->count ? g->entries[g->count - 1].entity : ZWE_ROOT;
    } else {
        if (g->count == g->capacity)
            return ZCONTRACT_CAPACITY;
        g->entries[g->count++].entity = h;
        g->active = h;
    }
    selection_changed(g);
    return ZCONTRACT_OK;
}

static enum zcontract_err target_pose(const zgizmo *g, const zscene *scene,
                                      const zgizmo_target *target, zwe_transform *out)
{
    if (!zwe_world_get(g->world, target->entity))
        return ZCONTRACT_STALE_HANDLE;
    if (!scene)
        return zg_world(g->world, target->entity, NULL, out);
    float p[3], q[4], s[3];
    if (!zscene_node_get_world_trs(scene, target->node, p, q, s))
        return ZCONTRACT_STALE_HANDLE;
    for (unsigned i = 0; i < 3; ++i) {
        out->position[i] = p[i];
        out->scale[i] = s[i];
        out->quaternion[i] = q[i];
    }
    out->quaternion[3] = q[3];
    double norm = hypot(zg_length(zg_vec(out->quaternion)), out->quaternion[3]);
    if (!(norm > 0) || !isfinite(norm))
        return ZCONTRACT_OUT_OF_RANGE;
    for (unsigned i = 0; i < 4; ++i)
        out->quaternion[i] /= norm;
    return zwe_transform_valid(out) ? ZCONTRACT_OK : ZCONTRACT_OUT_OF_RANGE;
}

static enum zcontract_err target_box(const zgizmo *g, const zscene *scene,
                                     const zgizmo_target *target, zg_box *box)
{
    zgizmo_vec3 min = target->min, max = target->max;
    if (!zg_finite(min) || !zg_finite(max) || min.x > max.x || min.y > max.y || min.z > max.z)
        return ZCONTRACT_INVALID_ARG;
    zwe_transform t;
    enum zcontract_err err = target_pose(g, scene, target, &t);
    if (err != ZCONTRACT_OK)
        return err;
    zgizmo_vec3 center = zg_add(zg_mul(min, 0.5), zg_mul(max, 0.5));
    zgizmo_vec3 half = zg_sub(zg_mul(max, 0.5), zg_mul(min, 0.5));
    center = (zgizmo_vec3){center.x * t.scale[0], center.y * t.scale[1], center.z * t.scale[2]};
    box->half = (zgizmo_vec3){half.x * t.scale[0], half.y * t.scale[1], half.z * t.scale[2]};
    box->origin = zg_add(zg_vec(t.position), zg_qrotate(t.quaternion, center));
    if (!zg_finite(box->origin) || !zg_finite(box->half))
        return ZCONTRACT_OUT_OF_RANGE;
    box->axis[0] = zg_qrotate(t.quaternion, (zgizmo_vec3){1, 0, 0});
    box->axis[1] = zg_qrotate(t.quaternion, (zgizmo_vec3){0, 1, 0});
    box->axis[2] = zg_qrotate(t.quaternion, (zgizmo_vec3){0, 0, 1});
    return ZCONTRACT_OK;
}

enum zcontract_err zgizmo_click(zgizmo *g, const zgizmo_camera *camera, zgizmo_cursor cursor,
                                const zscene *scene, const zgizmo_target *targets,
                                size_t count, bool toggle)
{
    zgizmo_ray ray;
    if (!zg_ready(g) || !targets || zgizmo_ray_from_cursor(camera, cursor, &ray) != ZCONTRACT_OK)
        return ZCONTRACT_INVALID_ARG;
    if (g->phase == ZGIZMO_DRAGGING)
        return ZCONTRACT_DENIED;
    zwe_handle hit = ZWE_ROOT;
    double nearest = INFINITY;
    for (size_t i = 0; i < count; ++i) {
        zg_box box;
        enum zcontract_err err = target_box(g, scene, &targets[i], &box);
        if (err != ZCONTRACT_OK)
            return err;
        double depth;
        if (!zg_ray_box(ray, &box, &depth))
            continue;
        if (depth < nearest || (depth == nearest && targets[i].entity < hit)) {
            nearest = depth;
            hit = targets[i].entity;
        }
    }
    return zgizmo_select(g, hit, toggle);
}

static bool frustum(const zgizmo_camera *camera, zgizmo_cursor a, zgizmo_cursor b,
                    zgizmo_vec3 corners[8])
{
    double inv[16];
    if (!isfinite(a.x) || !isfinite(a.y) || !isfinite(b.x) || !isfinite(b.y) ||
        a.x == b.x || a.y == b.y || !zg_inverse(camera, inv))
        return false;
    for (unsigned i = 0; i < 8; ++i) {
        zgizmo_cursor c = {i & 1 ? b.x : a.x, i & 2 ? b.y : a.y};
        if (!zg_unproject(inv, c, i & 4 ? 1 : -1, &corners[i]))
            return false;
    }
    return true;
}

static bool separates(const zg_box *box, const zgizmo_vec3 relative[8], zgizmo_vec3 axis)
{
    if (!zg_unit(axis, &axis))
        return false;
    double min = INFINITY, max = -INFINITY;
    for (unsigned i = 0; i < 8; ++i) {
        double value = zg_dot(relative[i], axis);
        min = fmin(min, value);
        max = fmax(max, value);
    }
    double radius = box->half.x * fabs(zg_dot(box->axis[0], axis)) +
                    box->half.y * fabs(zg_dot(box->axis[1], axis)) +
                    box->half.z * fabs(zg_dot(box->axis[2], axis));
    return min > radius || max < -radius;
}

static bool frustum_faces_separate(const zg_box *box, const zgizmo_vec3 relative[8],
                                    const zgizmo_vec3 corners[8])
{
    static const unsigned faces[][3] = {
        {0, 1, 2}, {4, 5, 6}, {0, 2, 4}, {1, 3, 5}, {0, 1, 4}, {2, 3, 6}
    };
    for (unsigned i = 0; i < 6; ++i) {
        zgizmo_vec3 origin = corners[faces[i][0]];
        zgizmo_vec3 a = zg_sub(corners[faces[i][1]], origin);
        zgizmo_vec3 b = zg_sub(corners[faces[i][2]], origin);
        if (separates(box, relative, zg_cross(a, b)))
            return true;
    }
    return false;
}

static bool frustum_hits(const zg_box *box, const zgizmo_vec3 corners[8])
{
    zgizmo_vec3 relative[8];
    for (unsigned i = 0; i < 8; ++i)
        relative[i] = zg_sub(corners[i], box->origin);
    if (frustum_faces_separate(box, relative, corners))
        return false;
    for (unsigned i = 0; i < 3; ++i) {
        if (separates(box, relative, box->axis[i]))
            return false;
        for (unsigned j = 0; j < 8; ++j) {
            for (unsigned bit = 1; bit < 8; bit *= 2) {
                if (j & bit)
                    continue;
                zgizmo_vec3 edge = zg_sub(corners[j | bit], corners[j]);
                if (separates(box, relative, zg_cross(edge, box->axis[i])))
                    return false;
            }
        }
    }
    return true;
}

static bool pending_contains(const zgizmo *g, size_t count, zwe_handle h)
{
    for (size_t i = 0; i < count; ++i) {
        if (g->entries[i].pending == h)
            return true;
    }
    return false;
}

static enum zcontract_err box_selection(zgizmo *g, const zscene *scene,
                                       const zgizmo_target *targets, size_t count,
                                       const zgizmo_vec3 corners[8], bool add)
{
    size_t n = add ? g->count : 0;
    zwe_handle active = add ? g->active : ZWE_ROOT;
    for (size_t i = 0; i < n; ++i)
        g->entries[i].pending = g->entries[i].entity;
    for (size_t i = 0; i < count; ++i) {
        zg_box box;
        enum zcontract_err err = target_box(g, scene, &targets[i], &box);
        if (err != ZCONTRACT_OK)
            return err;
        zwe_handle h = targets[i].entity;
        if (!frustum_hits(&box, corners) || pending_contains(g, n, h))
            continue;
        if (n == g->capacity)
            return ZCONTRACT_CAPACITY;
        g->entries[n++].pending = h;
        active = h;
    }
    for (size_t i = 0; i < n; ++i)
        g->entries[i].entity = g->entries[i].pending;
    g->count = n;
    g->active = active;
    selection_changed(g);
    return ZCONTRACT_OK;
}

enum zcontract_err zgizmo_box(zgizmo *g, const zgizmo_camera *camera,
                              zgizmo_cursor a, zgizmo_cursor b, const zscene *scene,
                              const zgizmo_target *targets, size_t count, bool add)
{
    zgizmo_vec3 corners[8];
    if (!zg_ready(g) || !targets || !frustum(camera, a, b, corners))
        return ZCONTRACT_INVALID_ARG;
    if (g->phase == ZGIZMO_DRAGGING)
        return ZCONTRACT_DENIED;
    return box_selection(g, scene, targets, count, corners, add);
}
