/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

void zg_plane_axes(const zgizmo_vec3 axes[3], zgizmo_handle h, zgizmo_vec3 out[3])
{
    out[0] = axes[h == ZGIZMO_YZ ? 1 : 0];
    out[1] = axes[h == ZGIZMO_XY ? 1 : 2];
    out[2] = zg_cross(out[0], out[1]);
}

static zgizmo_primitive arrow_part(const zg_frame *f, unsigned i, bool cone)
{
    zgizmo_vec3 axis = zg_mul(f->axis[i], f->size);
    return (zgizmo_primitive){
        .shape = cone ? ZGIZMO_CONE : ZGIZMO_LINE,
        .handle = (zgizmo_handle)(ZGIZMO_X + i),
        .origin = zg_add(f->pivot, zg_mul(axis, cone ? 0.78 : 0.18)),
        .end = zg_add(f->pivot, zg_mul(axis, cone ? 1 : 0.78)),
        .radius = cone ? 0.082 * f->size : 0
    };
}

static zgizmo_primitive quad(const zg_frame *f, zgizmo_handle h)
{
    zgizmo_primitive p = {.shape = ZGIZMO_QUAD, .handle = h};
    zg_plane_axes(f->axis, h, p.axis);
    p.origin = zg_add(f->pivot, zg_mul(zg_add(p.axis[0], p.axis[1]), 0.36 * f->size));
    p.half = (zgizmo_vec3){0.115 * f->size, 0.115 * f->size, 0};
    return p;
}

static void ring_frame(zgizmo_vec3 normal, zgizmo_vec3 axes[3])
{
    zgizmo_vec3 seed = fabs(normal.x) < 0.8 ? (zgizmo_vec3){1, 0, 0} : (zgizmo_vec3){0, 1, 0};
    zg_unit(zg_cross(seed, normal), &axes[0]);
    axes[1] = zg_cross(normal, axes[0]);
    axes[2] = normal;
}

static zgizmo_primitive ring(const zg_frame *f, zgizmo_handle h, zgizmo_vec3 normal,
                            double radius)
{
    zgizmo_primitive p = {.shape = ZGIZMO_RING, .handle = h, .origin = f->pivot,
                          .radius = radius * f->size};
    ring_frame(normal, p.axis);
    return p;
}

static zgizmo_primitive cube(const zg_frame *f, zgizmo_handle h)
{
    bool uniform = h == ZGIZMO_UNIFORM;
    zgizmo_vec3 direction = uniform ? f->uniform_axis : f->axis[h - ZGIZMO_X];
    double half = f->size * (uniform ? 0.085 : 0.074);
    zgizmo_primitive p = {
        .shape = ZGIZMO_CUBE, .handle = h,
        .origin = zg_add(f->pivot, zg_mul(direction, f->size * (uniform ? 0.36 : 1))),
        .half = {half, half, half}
    };
    for (unsigned i = 0; i < 3; ++i)
        p.axis[i] = f->axis[i];
    return p;
}

size_t zg_geometry(const zg_frame *f, zgizmo_tool tool, zgizmo_primitive *out)
{
    size_t n = 0;
    for (unsigned i = 0; i < 3; ++i) {
        zgizmo_handle h = (zgizmo_handle)(ZGIZMO_X + i);
        switch (tool) {
        case ZGIZMO_TRANSLATE:
            out[n++] = arrow_part(f, i, false);
            out[n++] = arrow_part(f, i, true);
            out[n++] = quad(f, (zgizmo_handle)(ZGIZMO_XY + i));
            break;
        case ZGIZMO_ROTATE:
            out[n++] = ring(f, h, f->axis[i], 0.88);
            break;
        case ZGIZMO_SCALE:
            out[n] = arrow_part(f, i, false);
            out[n++].end = zg_add(f->pivot, zg_mul(f->axis[i], 0.93 * f->size));
            out[n++] = cube(f, h);
            break;
        }
    }
    if (tool == ZGIZMO_ROTATE)
        out[n++] = ring(f, ZGIZMO_TRACKBALL, f->facing, 0.58);
    if (tool == ZGIZMO_SCALE)
        out[n++] = cube(f, ZGIZMO_UNIFORM);
    return n;
}

static double segment_distance(zgizmo_ray ray, zgizmo_vec3 a, zgizmo_vec3 b, double *depth)
{
    zgizmo_vec3 segment = zg_sub(b, a);
    zgizmo_vec3 axis;
    if (!zg_unit(segment, &axis))
        return INFINITY;
    double u = 0, t;
    if (!zg_line(ray, a, axis, &u, &t))
        u = zg_dot(zg_sub(ray.origin, a), axis);
    u = fmax(0, fmin(zg_length(segment), u));
    zgizmo_vec3 point = zg_add(a, zg_mul(axis, u));
    *depth = fmax(0, fmin(ray.length, zg_dot(zg_sub(point, ray.origin), ray.direction)));
    if (*depth == 0 || *depth == ray.length) {
        zgizmo_vec3 ray_point = zg_add(ray.origin, zg_mul(ray.direction, *depth));
        u = fmax(0, fmin(zg_length(segment), zg_dot(zg_sub(ray_point, a), axis)));
        point = zg_add(a, zg_mul(axis, u));
    }
    return zg_length(zg_sub(point, zg_add(ray.origin, zg_mul(ray.direction, *depth))));
}

static bool cone_hit(const zgizmo_primitive *p, zgizmo_ray ray, double tolerance, double *depth)
{
    zgizmo_vec3 axis;
    if (!zg_unit(zg_sub(p->end, p->origin), &axis))
        return false;
    double length = zg_length(zg_sub(p->end, p->origin));
    double offset = zg_dot(zg_sub(ray.origin, p->origin), axis);
    double along = zg_dot(ray.direction, axis);
    double first = 0, last = ray.length;
    if (fabs(along) > 1e-15) {
        double a = -offset / along, b = (length - offset) / along;
        first = fmax(first, fmin(a, b));
        last = fmin(last, fmax(a, b));
    } else if (offset < 0 || offset > length) {
        return false;
    }
    if (first > last)
        return false;
    /* Distance to the cone axis minus the tapered radius is convex along
     * the clipped ray. Minimize it over the part between base and tip. */
    zgizmo_vec3 a = zg_sub(zg_sub(ray.origin, p->origin), zg_mul(axis, offset));
    zgizmo_vec3 b = zg_sub(ray.direction, zg_mul(axis, along));
    double slope = p->radius * along / length;
    for (unsigned i = 0; i < 28; ++i) {
        double middle = first + (last - first) / 2;
        zgizmo_vec3 radial = zg_add(a, zg_mul(b, middle));
        if (zg_dot(radial, b) + slope * zg_length(radial) <= 0)
            first = middle;
        else
            last = middle;
    }
    *depth = first + (last - first) / 2;
    double radius = p->radius * (1 - (offset + *depth * along) / length);
    return zg_length(zg_add(a, zg_mul(b, *depth))) <= radius + tolerance;
}

static bool ring_hit(const zgizmo_primitive *p, zgizmo_ray ray, double tolerance, double *depth)
{
    double t;
    if (zg_plane(ray, p->origin, p->axis[2], &t) && t <= ray.length) {
        zgizmo_vec3 point = zg_add(ray.origin, zg_mul(ray.direction, t));
        double difference = zg_length(zg_sub(point, p->origin)) - p->radius;
        if (p->handle == ZGIZMO_TRACKBALL ? difference <= 0 : fabs(difference) <= tolerance) {
            *depth = t;
            return true;
        }
    }
    if (p->handle == ZGIZMO_TRACKBALL || fabs(zg_dot(ray.direction, p->axis[2])) > 0.35)
        return false;
    /* Chords recover grazing views where a ray skims the ring tube. Their
     * sagitta is below 0.002 times the ring radius. */
    zgizmo_vec3 previous = zg_add(p->origin, zg_mul(p->axis[0], p->radius));
    *depth = INFINITY;
    for (unsigned i = 1; i <= 64; ++i) {
        double angle = (2 * ZG_PI / 64) * i;
        zgizmo_vec3 radial = zg_add(zg_mul(p->axis[0], cos(angle)), zg_mul(p->axis[1], sin(angle)));
        zgizmo_vec3 next = zg_add(p->origin, zg_mul(radial, p->radius));
        if (segment_distance(ray, previous, next, &t) <= tolerance)
            *depth = fmin(*depth, t);
        previous = next;
    }
    return isfinite(*depth);
}

static bool primitive_hit(const zgizmo_primitive *p, zgizmo_ray ray, double tolerance, double *depth)
{
    switch (p->shape) {
    case ZGIZMO_LINE:
        return segment_distance(ray, p->origin, p->end, depth) <= tolerance;
    case ZGIZMO_CONE:
        return cone_hit(p, ray, tolerance, depth);
    case ZGIZMO_RING:
        return ring_hit(p, ray, tolerance, depth);
    case ZGIZMO_QUAD:
    case ZGIZMO_CUBE: {
        zg_box box = {.origin = p->origin, .axis = {p->axis[0], p->axis[1], p->axis[2]},
                      .half = zg_add(p->half, (zgizmo_vec3){tolerance, tolerance, tolerance})};
        return zg_ray_box(ray, &box, depth);
    }
    }
    return false;
}

zgizmo_handle zg_hit(const zg_frame *f, zgizmo_tool tool, zgizmo_ray ray)
{
    zgizmo_primitive p[ZGIZMO_MAX_PRIMITIVES];
    size_t count = zg_geometry(f, tool, p);
    zgizmo_handle hit = ZGIZMO_NONE;
    double nearest = INFINITY;
    for (size_t i = 0; i < count; ++i) {
        if (hit != ZGIZMO_NONE && p[i].handle == ZGIZMO_TRACKBALL)
            continue;
        double depth;
        zgizmo_vec3 sample;
        if (!primitive_hit(&p[i], ray, 0.042 * f->size, &depth) || depth >= nearest ||
            !zg_drag_sample(f, tool, p[i].handle, ray, &sample))
            continue;
        if (tool != ZGIZMO_SCALE || zg_length(sample) >= 0.05 * f->size) {
            hit = p[i].handle;
            nearest = depth;
        }
    }
    return hit;
}

enum zcontract_err zgizmo_draw(const zgizmo *g, const zgizmo_settings *s, const zgizmo_camera *c,
                               zgizmo_primitive *out, size_t *count)
{
    double inv[16];
    if (!zg_ready(g) || !zg_settings_ok(s) || !zg_inverse(c, inv) || !out || !count)
        return ZCONTRACT_INVALID_ARG;
    if (!g->count) {
        *count = 0;
        return ZCONTRACT_OK;
    }
    if (g->phase == ZGIZMO_DRAGGING) {
        zg_frame f = zg_drag_frame(g);
        *count = zg_geometry(&f, g->settings.tool, out);
        return ZCONTRACT_OK;
    }
    zg_frame f;
    enum zcontract_err err = zg_make_frame(g, s, c, inv, &f);
    if (err != ZCONTRACT_OK)
        return err;
    *count = zg_geometry(&f, s->tool, out);
    return ZCONTRACT_OK;
}

enum zcontract_err zgizmo_hover(zgizmo *g, const zgizmo_settings *s, const zgizmo_camera *c,
                                zgizmo_cursor cursor, zgizmo_handle *out)
{
    double inv[16];
    zgizmo_ray ray;
    if (!zg_ready(g) || !zg_settings_ok(s) || !zg_inverse(c, inv) || !zg_ray(inv, cursor, &ray) || !out)
        return ZCONTRACT_INVALID_ARG;
    if (g->phase == ZGIZMO_DRAGGING)
        return ZCONTRACT_DENIED;
    zgizmo_handle hit = ZGIZMO_NONE;
    if (g->count) {
        zg_frame f;
        enum zcontract_err err = zg_make_frame(g, s, c, inv, &f);
        if (err != ZCONTRACT_OK)
            return err;
        hit = zg_hit(&f, s->tool, ray);
    }
    g->phase = hit == ZGIZMO_NONE ? ZGIZMO_IDLE : ZGIZMO_HOVER;
    g->handle = hit;
    *out = hit;
    return ZCONTRACT_OK;
}
