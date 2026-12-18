/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zblendshape/zblendshape.h"

#include <float.h>
#include <math.h>
#include <string.h>

static bool span(const void *p, size_t count, size_t width)
{
    return !count || (p && count <= PTRDIFF_MAX / width &&
                      (uintptr_t)p <= UINTPTR_MAX - count * width);
}

static bool separate(const void *a, size_t n, const void *b, size_t m)
{
    return !m || (uintptr_t)a + n <= (uintptr_t)b ||
           (uintptr_t)b + m <= (uintptr_t)a;
}

static bool valid(zb_vec v)
{
    return isfinite(v.x) && isfinite(v.y) && isfinite(v.z);
}

static double clamp(double x, double lo, double hi)
{
    return x < lo ? lo : x > hi ? hi : x;
}

static double influence(zb_shape s, const double *weights, size_t channels)
{
    double w = 1;
    for (size_t i = 0; i < s.arity; ++i) {
        size_t k = s.drivers[i];
        if (k >= channels || !isfinite(weights[k])) return -1;
        double v = clamp(weights[k], 0, 1);
        w = s.mode == ZB_MIN ? fmin(w, v) : w * v;
    }
    return w;
}

static bool readable(zb_shape s, zb_vertex *out, size_t bytes)
{
    return s.arity && (s.mode == ZB_MIN || s.mode == ZB_PRODUCT) &&
           span(s.drivers, s.arity, sizeof(size_t)) &&
           separate(out, bytes, s.drivers, s.arity * sizeof(size_t)) &&
           span(s.deltas, s.count, sizeof(zb_delta)) &&
           separate(out, bytes, s.deltas, s.count * sizeof(zb_delta));
}

static zb_vec add(zb_vec a, zb_vec d, double w)
{
    return (zb_vec){a.x + w*d.x, a.y + w*d.y, a.z + w*d.z};
}

static bool apply(zb_shape s, double w, zb_vertex *out, size_t vertices)
{
    if (w < 0) return false;
    if (w == 0) return true;
    for (size_t i = 0; i < s.count; ++i) {
        zb_delta d = s.deltas[i];
        if (d.index >= vertices) return false;
        zb_vertex *v = &out[d.index];
        v->position = add(v->position, d.offset.position, w);
        v->normal = add(v->normal, d.offset.normal, w);
        if (!valid(v->position) || !valid(v->normal)) return false;
    }
    return true;
}

static bool finish(zb_vertex *v, zb_vertex base)
{
    zb_vec n = base.normal;
    double sq = n.x*n.x + n.y*n.y + n.z*n.z;
    if (!valid(base.position) || !isfinite(sq) || fabs(sq - 1) > 32*DBL_EPSILON)
        return false;
    if (n.x == v->normal.x && n.y == v->normal.y && n.z == v->normal.z)
        return true;
    n = v->normal;
    double scale = fmax(fabs(n.x), fmax(fabs(n.y), fabs(n.z)));
    if (!scale) return false;
    double x = n.x/scale, y = n.y/scale, z = n.z/scale;
    double length = sqrt(x*x + y*y + z*z);
    v->normal = (zb_vec){x/length, y/length, z/length};
    return true;
}

static bool shape_spans(const zb_shape *shapes, size_t count, zb_vertex *out, size_t bytes)
{
    for (size_t i = 0; i < count; ++i)
        if (!readable(shapes[i], out, bytes)) return false;
    return true;
}

bool zb_compose(const zb_vertex *base, size_t vertices,
                const zb_shape *shapes, size_t count,
                const double *weights, size_t channels,
                zb_vertex *out, size_t capacity)
{
    if (!vertices || capacity < vertices || !span(out, vertices, sizeof *out) ||
        !span(base, vertices, sizeof *base) || !span(shapes, count, sizeof *shapes) ||
        !span(weights, channels, sizeof *weights)) return false;
    size_t bytes = vertices * sizeof *out;
    if (!separate(out, bytes, base, bytes) ||
        !separate(out, bytes, shapes, count * sizeof *shapes) ||
        !separate(out, bytes, weights, channels * sizeof *weights)) return false;
    if (!shape_spans(shapes, count, out, bytes)) return false;
    memcpy(out, base, bytes);
    for (size_t i = 0; i < count; ++i)
        if (!apply(shapes[i], influence(shapes[i], weights, channels), out, vertices))
            return false;
    for (size_t i = 0; i < vertices; ++i)
        if (!finish(&out[i], base[i])) return false;
    return true;
}

static double smooth(double t)
{
    return clamp(t*t*(3 - 2*t), 0, 1);
}

static double envelope(zb_cue c, double t)
{
    if (!isfinite(c.start) || !isfinite(c.end) || !isfinite(c.peak) ||
        !isfinite(c.strength) || c.strength < 0 || c.strength > 1 ||
        !(c.start < c.peak && c.peak < c.end) || !isfinite(c.end - c.start))
        return -1;
    if (t <= c.start || t >= c.end) return 0;
    double u = t < c.peak ? (t-c.start)/(c.peak-c.start) : (c.end-t)/(c.end-c.peak);
    return c.strength * smooth(u);
}

bool zb_visemes(const zb_cue *cues, size_t count, double time,
                double *weights, size_t channels)
{
    if (!channels || !isfinite(time) || !span(weights, channels, sizeof *weights) ||
        !span(cues, count, sizeof *cues) ||
        !separate(weights, channels * sizeof *weights, cues, count * sizeof *cues))
        return false;
    for (size_t i = 0; i < channels; ++i) weights[i] = 0;
    for (size_t i = 0; i < count; ++i) {
        size_t k = cues[i].channel;
        double a = envelope(cues[i], time);
        if (k >= channels || a < 0) return false;
        weights[k] += (1 - weights[k]) * a;
    }
    return true;
}

static bool eye_valid(zb_eye e)
{
    return fabs(e.yaw) <= 35 && fabs(e.pitch) <= 25 &&
           e.closure >= 0 && e.closure <= 1;
}

static bool aim(zb_eye start, zb_vec p, double eye_x, double u, double blink, zb_eye *e)
{
    const double degrees = 57.29577951308232;
    double x = p.x - eye_x;
    double horizontal = hypot(x, p.z);
    if (!isfinite(horizontal) || (!horizontal && !p.y)) return false;
    double yaw;
    if (p.z > 0)
        yaw = clamp(atan2(x, p.z)*degrees, -35, 35);
    else
        yaw = fabs(p.x) <= 1e-12 ? 0 : copysign(35, p.x);
    double pitch = clamp(atan2(p.y, horizontal)*degrees, -25, 25);
    e->yaw = clamp(start.yaw + u*(yaw-start.yaw), -35, 35);
    e->pitch = clamp(start.pitch + u*(pitch-start.pitch), -25, 25);
    double follow = 0.12 - 0.004*e->pitch;
    e->closure = follow + (1-follow)*blink;
    return true;
}

bool zb_track(zb_eyes initial, zb_vec target, double separation,
              double progress, double blink_time, zb_eyes *out)
{
    if (!out || !valid(target) || !isfinite(separation) || !(separation/2 > 0) ||
        !isfinite(progress) || !isfinite(blink_time) ||
        !eye_valid(initial.left) || !eye_valid(initial.right)) return false;
    double u = smooth(clamp(progress, 0, 1));
    double blink = envelope((zb_cue){0, 0, 0.05, 0.20, 1}, blink_time);
    return aim(initial.left, target, -separation/2, u, blink, &out->left) &&
           aim(initial.right, target, separation/2, u, blink, &out->right);
}

static uint64_t mix(uint64_t h, uint64_t bits)
{
    for (unsigned i = 0; i < 8; ++i) {
        h = (h ^ (bits & 255)) * UINT64_C(1099511628211);
        bits >>= 8;
    }
    return h;
}

static uint64_t triple(uint64_t h, zb_vec v)
{
    static_assert(sizeof(double) == sizeof(uint64_t));
    double values[] = {v.x, v.y, v.z};
    for (size_t i = 0; i < 3; ++i) {
        uint64_t bits = 0;
        if (values[i] != 0) memcpy(&bits, &values[i], sizeof bits);
        h = mix(h, bits);
    }
    return h;
}

bool zb_digest(const zb_vertex *mesh, size_t count, zb_eyes eyes, uint64_t *out)
{
    if (!out || !count || !span(mesh, count, sizeof *mesh) ||
        !separate(out, sizeof *out, mesh, count * sizeof *mesh) ||
        !eye_valid(eyes.left) || !eye_valid(eyes.right)) return false;
    uint64_t h = mix(UINT64_C(14695981039346656037), count);
    for (size_t i = 0; i < count; ++i) {
        if (!valid(mesh[i].position) || !valid(mesh[i].normal)) return false;
        h = triple(triple(h, mesh[i].position), mesh[i].normal);
    }
    zb_eye l = eyes.left, r = eyes.right;
    h = triple(h, (zb_vec){l.yaw, l.pitch, l.closure});
    *out = triple(h, (zb_vec){r.yaw, r.pitch, r.closure});
    return true;
}
