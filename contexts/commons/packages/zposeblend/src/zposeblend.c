/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zposeblend/zposeblend.h"

#include <math.h>

static bool overlap(const void *a, size_t m, const void *b, size_t n)
{
    uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;
    return x <= y ? y - x < m : x - y < n;
}

static bool unit(double w)
{
    return w >= 0 && w <= 1;
}

static bool valid_point(zp_point p)
{
    return isfinite(p.x) && isfinite(p.y);
}

static double radius(zp_point p, zp_space space)
{
    return space == ZP_POLAR ? hypot(p.x, p.y) : 0;
}

static double band(const zp_point *s, size_t n, size_t i, zp_point p, zp_space space)
{
    double r = radius(s[i], space), best = 1;
    double x = p.x - s[i].x, y = p.y - s[i].y, z = radius(p, space) - r;
    for (size_t j = 0; j < n; ++j) {
        if (i == j) continue;
        double a = s[j].x - s[i].x, b = s[j].y - s[i].y;
        double c = radius(s[j], space) - r;
        double scale = fmax(fabs(a), fmax(fabs(b), fabs(c)));
        if (!(scale > 0) || !isfinite(scale)) return -1;
        a /= scale;
        b /= scale;
        c /= scale;
        if (p.x == s[j].x && p.y == s[j].y) best = 0;
        double u = ((x / scale) * a + (y / scale) * b + (z / scale) * c)
                   / (a*a + b*b + c*c);
        if (!isfinite(u)) return -1;
        best = fmin(best, 1 - u);
    }
    best = fmax(0, best);
    return best * best * (3 - 2 * best);
}

bool zp_weights(const zp_point *s, size_t n, zp_point p,
                zp_space space, double *out, size_t capacity)
{
    if (!s || !out || !n || n > capacity || n > SIZE_MAX / sizeof(*s)) return false;
    if (!valid_point(p) || (space != ZP_CARTESIAN && space != ZP_POLAR)) return false;
    if (overlap(s, n * sizeof(*s), out, n * sizeof(*out))) return false;
    double sum = 0, correction = 0;
    for (size_t i = 0; i < n; ++i) {
        if (!valid_point(s[i])) return false;
        double w = band(s, n, i, p, space);
        if (w < 0) return false;
        double term = w - correction, next = sum + term;
        correction = (next - sum) - term;
        sum = next;
    }
    if (!(sum > 0)) return false;
    for (size_t i = 0; i < n; ++i) out[i] = band(s, n, i, p, space) / sum;
    return true;
}

bool zp_mask(const zp_bone *bones, size_t n, double *out, size_t capacity)
{
    if (!bones || !out || !n || n > capacity || n > SIZE_MAX / sizeof(*bones)) return false;
    if (overlap(bones, n * sizeof(*bones), out, n * sizeof(*out))) return false;
    for (size_t i = 0; i < n; ++i) {
        if (!unit(bones[i].weight)) return false;
        if (bones[i].parent != SIZE_MAX && bones[i].parent >= i) return false;
    }
    for (size_t i = 0; i < n; ++i) {
        size_t parent = bones[i].parent;
        out[i] = bones[i].weight * (parent == SIZE_MAX ? 1 : out[parent]);
    }
    return true;
}

static double dot(zp_quat a, zp_quat b)
{
    return a.x*b.x + a.y*b.y + a.z*b.z + a.w*b.w;
}

static zp_quat scale_q(zp_quat q, double s)
{
    return (zp_quat){q.x*s, q.y*s, q.z*s, q.w*s};
}

static bool normalize(zp_quat *q)
{
    double largest = fmax(fmax(fabs(q->x), fabs(q->y)), fmax(fabs(q->z), fabs(q->w)));
    if (!(largest > 0) || !isfinite(largest)) return false;
    *q = (zp_quat){q->x/largest, q->y/largest, q->z/largest, q->w/largest};
    double len = sqrt(dot(*q, *q));
    if (!(len > 0) || !isfinite(len)) return false;
    *q = scale_q(*q, 1 / len);
    return true;
}

static zp_quat product(zp_quat a, zp_quat b)
{
    return (zp_quat){
        a.w*b.x + a.x*b.w + a.y*b.z - a.z*b.y,
        a.w*b.y - a.x*b.z + a.y*b.w + a.z*b.x,
        a.w*b.z + a.x*b.y - a.y*b.x + a.z*b.w,
        a.w*b.w - a.x*b.x - a.y*b.y - a.z*b.z
    };
}

static zp_quat mix(zp_quat a, zp_quat b, double t, bool spherical)
{
    double d = dot(a, b);
    if (d < 0) {
        b = scale_q(b, -1);
        d = -d;
    }
    double u = 1 - t, v = t;
    if (spherical && d < 1 - 1e-12) {
        double theta = acos(d), den = sin(theta);
        u = sin(u * theta) / den;
        v = sin(v * theta) / den;
    }
    a = scale_q(a, u);
    b = scale_q(b, v);
    return (zp_quat){a.x+b.x, a.y+b.y, a.z+b.z, a.w+b.w};
}

static double coordinate(double a, double b, double t, zp_mode mode)
{
    if (mode == ZP_EXTRACT) return b - a;
    if (mode == ZP_APPLY) return a + b*t;
    return a*(1-t) + b*t;
}

static bool compose(zp_joint a, zp_joint b, double t, zp_mode mode, zp_joint *out)
{
    zp_quat p = a.rotation, q = b.rotation;
    if (!normalize(&p) || !normalize(&q)) return false;
    if (mode == ZP_EXTRACT) {
        zp_quat inverse = {-p.x, -p.y, -p.z, p.w};
        out->rotation = product(inverse, q);
    } else if (mode == ZP_APPLY) {
        zp_quat identity = {0, 0, 0, 1};
        out->rotation = product(p, mix(identity, q, t, true));
    } else {
        out->rotation = mix(p, q, t, mode == ZP_SLERP);
    }
    out->x = coordinate(a.x, b.x, t, mode);
    out->y = coordinate(a.y, b.y, t, mode);
    out->z = coordinate(a.z, b.z, t, mode);
    return isfinite(out->x) && isfinite(out->y) && isfinite(out->z)
           && normalize(&out->rotation);
}

static bool pose_buffers(const zp_joint *a, const zp_joint *b, size_t n,
                         const double *mask, zp_joint *out, size_t capacity)
{
    if (!a || !b || !out || !n || n > capacity || n > SIZE_MAX / sizeof(*a)) return false;
    size_t bytes = n * sizeof(*a);
    if (a != out && overlap(a, bytes, out, bytes)) return false;
    if (b != out && overlap(b, bytes, out, bytes)) return false;
    return !mask || !overlap(mask, n * sizeof(*mask), out, bytes);
}

bool zp_pose(const zp_joint *a, const zp_joint *b, size_t n,
             zp_mode mode, double weight, const double *mask,
             zp_joint *out, size_t capacity)
{
    if (!pose_buffers(a, b, n, mask, out, capacity)) return false;
    if (!unit(weight) || mode < ZP_NLERP || mode > ZP_APPLY) return false;
    if (mode == ZP_EXTRACT && (mask || weight != 1)) return false;
    for (int pass = 0; pass < 2; ++pass) {
        for (size_t i = 0; i < n; ++i) {
            double m = mask ? mask[i] : 1;
            zp_joint result;
            if (!unit(m) || !compose(a[i], b[i], weight*m, mode, &result)) return false;
            if (pass) out[i] = result;
        }
    }
    return true;
}

static bool finite_motion(zp_motion m)
{
    return isfinite(m.x) && isfinite(m.v) && isfinite(m.a);
}

bool zp_quintic(zp_motion start, double duration, double time, zp_motion *out)
{
    if (!out || !finite_motion(start) || !isfinite(duration) || duration <= 0) return false;
    if (!isfinite(time) || time < 0) return false;
    if (time == 0 || time >= duration) {
        *out = time == 0 ? start : (zp_motion){0};
        return true;
    }
    double u = time / duration, h = (duration - time) / duration;
    double b = 3*start.x + duration*start.v;
    double c = 6*start.x + 3*duration*start.v + 0.5*start.a*duration*duration;
    double p = start.x + u*(b + u*c), dp = b + 2*u*c;
    zp_motion result = {
        h*h*h*p,
        h*h*(h*dp - 3*p) / duration,
        h*(6*p - 6*h*dp + 2*h*h*c) / duration / duration
    };
    if (!finite_motion(result)) return false;
    *out = result;
    return true;
}

bool zp_damper(double offset, double velocity, double rate, double time, zp_motion *out)
{
    if (!out || !isfinite(offset) || !isfinite(velocity)) return false;
    if (!isfinite(time) || time < 0 || !isfinite(rate) || rate <= 0) return false;
    double b = velocity + rate*offset, e = exp(-rate*time);
    double x = (offset + b*time)*e, v = (velocity - rate*b*time)*e;
    zp_motion result = {x, v, -rate*(2*v + rate*x)};
    if (!finite_motion(result)) return false;
    *out = result;
    return true;
}
