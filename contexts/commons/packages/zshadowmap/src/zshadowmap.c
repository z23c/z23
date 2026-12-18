/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zshadowmap/zshadowmap.h"

#include <math.h>

static bool positive(double x)
{
    return isfinite(x) && x > 0;
}

static bool overlaps(const void *a, size_t n, const void *b, size_t m)
{
    uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;
    return x <= y ? y - x < n : x - y < m;
}

static double split(double a, double b, double lambda, double t)
{
    double linear = a + (b - a) * t;
    if (lambda == 0) return linear;
    double ratio = b / a;
    double geometric = isfinite(ratio) ? a * pow(ratio, t)
                                        : exp((1 - t) * log(a) + t * log(b));
    return lambda * geometric + (1 - lambda) * linear;
}

bool zsm_splits(double a, double b, double lambda, uint32_t n,
                double *edges, size_t capacity)
{
    if (!edges || !n || n > 256 || capacity <= n || !positive(a) ||
        !positive(b) || b <= a || !(lambda >= 0 && lambda <= 1)) return false;
    double tmp[257];
    tmp[0] = a;
    for (uint32_t i = 1; i <= n; ++i) {
        tmp[i] = i == n ? b : split(a, b, lambda, (double)i / n);
        if (!(tmp[i] > tmp[i - 1])) return false;
    }
    for (uint32_t i = 0; i <= n; ++i) edges[i] = tmp[i];
    return true;
}

static double dot(zsm_vec a, zsm_vec b)
{
    return a.x*b.x + a.y*b.y + a.z*b.z;
}

static zsm_vec cross(zsm_vec a, zsm_vec b)
{
    return (zsm_vec){a.y*b.z - a.z*b.y, a.z*b.x - a.x*b.z, a.x*b.y - a.y*b.x};
}

static zsm_vec scale(zsm_vec a, double k)
{
    return (zsm_vec){a.x*k, a.y*k, a.z*k};
}

static bool unit(zsm_vec a, zsm_vec *v)
{
    double len = hypot(hypot(a.x, a.y), a.z);
    if (!positive(len)) return false;
    *v = (zsm_vec){a.x/len, a.y/len, a.z/len};
    return true;
}

static bool sphere(const zsm_slice *s, zsm_ortho *o)
{
    double a = s->near_z, b = s->far_z, h = s->tan_half_y;
    zsm_vec f;
    if (!positive(a) || !positive(b) || a >= b || !positive(h) ||
        !positive(s->aspect) || !unit(s->forward, &f)) return false;
    double k = hypot(h, h * s->aspect);
    if (!positive(k)) return false;
    /* Equalize squared distances to both rings, clamping at the far ring. */
    double d = fmin(b, (a + (b - a) / 2) * (1 + k*k));
    o->radius = fmax(hypot(d - a, k*a), hypot(b - d, k*b));
    o->center = (zsm_vec){s->eye.x + d*f.x, s->eye.y + d*f.y, s->eye.z + d*f.z};
    return positive(o->radius);
}

static bool bounds(double c, double step, double n, double r, double *lo, double *hi)
{
    double index = round(c / step);
    if (fabs(index) > 0x1p50) return false;
    *lo = (index - n/2) * step;
    *hi = (index + n/2) * step;
    return isfinite(*lo) && isfinite(*hi) && *lo <= c-r && *hi >= c+r;
}

static bool light_basis(const zsm_slice *s, zsm_ortho *o)
{
    zsm_vec up;
    if (!unit(s->light, &o->z) || !unit(s->light_up, &up)) return false;
    zsm_vec right = cross(up, o->z);
    if (dot(right, right) < 1e-24 || !unit(right, &o->x)) return false;
    o->y = cross(o->z, o->x);
    return true;
}

bool zsm_fit(const zsm_slice *s, zsm_ortho *out)
{
    zsm_ortho o;
    if (!s || !out || overlaps(s, sizeof *s, out, sizeof *out) ||
        s->resolution < 2 || !sphere(s, &o) || !light_basis(s, &o)) return false;
    double n = s->resolution, r = o.radius;
    o.texel = (r / (n - 1) * 2) * (1 + 0x1p-44);
    double z = dot(o.z, o.center);
    o.min.z = z - r;
    o.max.z = z + r;
    if (!isfinite(o.min.z) || !isfinite(o.max.z) || o.min.z >= o.max.z ||
        !positive(o.texel)) return false;
    if (!bounds(dot(o.x, o.center), o.texel, n, r, &o.min.x, &o.max.x) ||
        !bounds(dot(o.y, o.center), o.texel, n, r, &o.min.y, &o.max.y)) return false;
    *out = o;
    return true;
}

bool zsm_blend(double depth, double start, double end, double *factor)
{
    if (!factor || !isfinite(depth) || !isfinite(start) || !isfinite(end) ||
        start >= end || !isfinite(end - start)) return false;
    double t = depth <= start ? 0 : depth >= end ? 1 : (depth-start)/(end-start);
    *factor = t*t*(3 - 2*t);
    return true;
}

static bool nonnegative(double v)
{
    return isfinite(v) && v >= 0;
}

bool zsm_offset(zsm_vec normal, zsm_vec to_light, double slope_scale,
                double normal_scale, double limit, zsm_bias *out)
{
    zsm_vec n, l;
    if (!out || !unit(normal, &n) || !unit(to_light, &l) ||
        !nonnegative(slope_scale) || !nonnegative(normal_scale) ||
        !nonnegative(limit)) return false;
    double cosine = fmin(1, fmax(0, dot(n, l)));
    double sine = sqrt(1 - cosine*cosine);
    double shift = fmin(limit, normal_scale*sine);
    double depth = fmin(limit - shift, slope_scale*sine / fmax(cosine, 1e-8));
    *out = (zsm_bias){scale(n, shift), depth};
    return true;
}

static bool valid_map(const zsm_query *q, const zsm_result *out)
{
    if (!q || !out || !q->depth || !q->width || !q->height ||
        q->height > SIZE_MAX / sizeof(double) / q->width) return false;
    size_t count = (size_t)q->width * q->height;
    return count <= q->capacity &&
           !overlaps(q, sizeof *q, out, sizeof *out) &&
           !overlaps(q->depth, count*sizeof(double), out, sizeof *out) &&
           !overlaps(q->depth, count*sizeof(double), q, sizeof *q);
}

static bool valid_query(const zsm_query *q)
{
    return q->samples && q->samples <= 4096 && nonnegative(q->search) &&
           nonnegative(q->x) && q->x <= q->width-1 &&
           nonnegative(q->y) && q->y <= q->height-1 &&
           positive(q->receiver) && nonnegative(q->bias) && q->bias < q->receiver &&
           nonnegative(q->light_width) && positive(q->texel) && isfinite(q->rotation);
}

typedef struct { double x, y; } point;

static point tap(const zsm_query *q, uint32_t i, double radius)
{
    double angle = q->rotation + i * 2.39996322972865332;
    double r = radius * sqrt((i + 0.5) / q->samples);
    return (point){fmin(q->width-1, fmax(0, q->x + r*cos(angle))),
                   fmin(q->height-1, fmax(0, q->y + r*sin(angle)))};
}

static double read_depth(const zsm_query *q, uint32_t x, uint32_t y)
{
    return q->depth[(size_t)y*q->width + x];
}

static bool search(const zsm_query *q, zsm_result *r)
{
    for (uint32_t i = 0; i < q->samples; ++i) {
        point p = tap(q, i, q->search);
        double d = read_depth(q, (uint32_t)(p.x+0.5), (uint32_t)(p.y+0.5));
        if (!positive(d)) return false;
        if (d < q->receiver - q->bias) {
            ++r->blockers;
            r->blocker_depth += (d - r->blocker_depth) / r->blockers;
        }
    }
    return true;
}

static double compare(const zsm_query *q, uint32_t x, uint32_t y)
{
    double d = read_depth(q, x, y);
    if (!positive(d)) return NAN;
    return d >= q->receiver - q->bias;
}

static double mix(double a, double b, double t)
{
    return a + (b-a)*t;
}

static double filter(const zsm_query *q, point p)
{
    uint32_t x = (uint32_t)p.x, y = (uint32_t)p.y;
    uint32_t u = x < q->width-1 ? x+1 : x;
    uint32_t v = y < q->height-1 ? y+1 : y;
    double a = mix(compare(q,x,y), compare(q,u,y), p.x-x);
    double b = mix(compare(q,x,v), compare(q,u,v), p.x-x);
    return mix(a, b, p.y-y);
}

bool zsm_pcss(const zsm_query *q, zsm_result *out)
{
    zsm_result r = {.visibility = 1};
    if (!valid_map(q, out) || !valid_query(q) || !search(q, &r)) return false;
    if (r.blockers) {
        double gap = q->receiver - r.blocker_depth;
        r.penumbra = gap * q->light_width;
        if (!q->directional) r.penumbra /= r.blocker_depth;
        double radius = (r.penumbra / 2) / q->texel;
        if (!nonnegative(radius)) return false;
        double sum = 0;
        for (uint32_t i = 0; i < q->samples; ++i)
            sum += filter(q, tap(q, i, radius));
        if (!isfinite(sum)) return false;
        r.visibility = sum / q->samples;
    }
    *out = r;
    return true;
}
