/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zvoxelao/zvoxelao.h"

#include <float.h>
#include <math.h>

static const double pi = 3.14159265358979323846;

static double clamp(double x, double lo, double hi)
{
    return x < lo ? lo : x > hi ? hi : x;
}

/* Half slice with projected normal (s,c) in the radial and axial basis. */
static double integral(double h, double s, double c)
{
    double u = sin(h);
    return 0.5 * (c*u*u + s*(h - u*cos(h)));
}

double zvoxelao_slice(double left, double right, double tilt)
{
    if (!isfinite(left) || !isfinite(right) || !isfinite(tilt) ||
        left > 0 || right < 0 || left < -pi || right > pi || fabs(tilt) > pi/2)
        return NAN;
    double s = sin(tilt), c = cos(tilt);
    return integral(fmin(-left, pi/2 - tilt), -s, c)
         + integral(fmin(right, pi/2 + tilt), s, c);
}

static bool overlaps(const void *a, size_t n, const void *b, size_t m)
{
    uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;
    return x <= y ? y-x < n : x-y < m;
}

static bool layout(const zvoxelao_view *v, size_t x, size_t y, zvoxelao_result *out)
{
    if (!v || !out || !v->depth || x >= v->width || y >= v->height)
        return false;
    if (v->width > PTRDIFF_MAX / sizeof(double) / v->height ||
        v->capacity > SIZE_MAX / sizeof(double) || v->capacity < v->width*v->height)
        return false;
    return !overlaps(v, sizeof *v, out, sizeof *out) &&
           !overlaps(v->depth, v->capacity*sizeof(double), out, sizeof *out);
}

static bool settings(const zvoxelao_view *v)
{
    return v->pitch > 0 && isfinite(v->pitch) &&
           v->radius > 0 && isfinite(v->radius) &&
           v->slices > 0 && v->slices <= 4096 &&
           v->steps > 0 && v->steps <= 65536;
}

static bool normalize(zvoxelao_vec *n)
{
    double length = hypot(hypot(n->x, n->y), n->z);
    if (!(length >= DBL_MIN) || !isfinite(length))
        return false;
    n->x /= length;
    n->y /= length;
    n->z /= length;
    return true;
}

typedef struct {
    const zvoxelao_view *view;
    size_t x, y;
    double depth;
    zvoxelao_vec normal;
} origin;

static bool offset(size_t start, size_t limit, double delta, size_t *index)
{
    ptrdiff_t d = (ptrdiff_t)round(delta);
    if (d < -(ptrdiff_t)start || d >= (ptrdiff_t)(limit-start))
        return false;
    *index = (size_t)((ptrdiff_t)start + d);
    return true;
}

static double horizon(origin p, double dx, double dy, double tangent)
{
    const zvoxelao_view *v = p.view;
    double h = tangent;
    for (unsigned i = 1; i <= v->steps; ++i) {
        size_t x, y;
        if (!offset(p.x, v->width, i*dx, &x) || !offset(p.y, v->height, i*dy, &y))
            break;
        double rx = (double)((ptrdiff_t)x-(ptrdiff_t)p.x);
        double ry = (double)((ptrdiff_t)y-(ptrdiff_t)p.y);
        double r = hypot(rx, ry);
        if (v->pitch >= v->radius/r)
            break;
        double z = v->depth[y*v->width+x];
        if (!(z > 0) || !isfinite(z))
            return NAN;
        double lateral = r*v->pitch, rise = p.depth-z;
        double t = hypot(lateral, rise)/v->radius;
        double facing = ((rx*p.normal.x + ry*p.normal.y)/r)*lateral;
        /* Rounded pixel offsets can differ from the slice direction. */
        double error = 8*DBL_EPSILON*fmax(lateral, fmax(p.depth, z)*p.normal.z);
        if (t >= 1 || facing <= -rise*p.normal.z + error)
            continue;
        double weight = fmin(1, 2*(1-t));
        double angle = atan2(lateral, rise);
        h = fmin(h, (1-weight)*tangent + weight*angle);
    }
    return h;
}

typedef struct {
    double open, visible;
    zvoxelao_vec moment;
} accumulator;

static bool half_slice(origin p, zvoxelao_vec n, double dx, double dy, accumulator *a)
{
    double s = n.x*dx + n.y*dy, c = n.z;
    double tangent = pi/2 + atan2(s, c);
    double h = horizon(p, dx, dy, tangent);
    if (!isfinite(h))
        return false;
    a->open += integral(tangent, s, c);
    a->visible += integral(h, s, c);

    /* First moment of the same density times (sin theta, cos theta). */
    double u = sin(h), w = cos(h);
    double radial = (c*u*u*u + s*(1-w)*(1-w)*(2+w))/3;
    a->moment.x += dx*radial;
    a->moment.y += dy*radial;
    a->moment.z += (c*(1-w*w*w) + s*u*u*u)/3;
    return true;
}

bool zvoxelao_sample(const zvoxelao_view *v, size_t x, size_t y,
                     zvoxelao_vec n, zvoxelao_result *out)
{
    if (!layout(v, x, y, out) || !settings(v) || !normalize(&n) || n.z <= 0)
        return false;
    origin p = {v, x, y, v->depth[y*v->width+x], n};
    if (!(p.depth > 0) || !isfinite(p.depth))
        return false;
    accumulator a = {0};
    for (unsigned i = 0; i < v->slices; ++i) {
        double phi = pi*i/v->slices;
        double dx = cos(phi), dy = sin(phi);
        if (!half_slice(p, n, dx, dy, &a) || !half_slice(p, n, -dx, -dy, &a))
            return false;
    }
    if (a.visible == a.open || !normalize(&a.moment))
        a.moment = n;
    *out = (zvoxelao_result){clamp(a.visible/a.open, 0, 1), a.moment};
    return true;
}

static double bounce(double x, double color)
{
    double r = clamp(color, 0, 1);
    double a = 2.0404*r - 0.3324;
    double b = -4.7951*r + 0.6417;
    double c = 2.7552*r + 0.6903;
    return clamp(((x*a + b)*x + c)*x, x, 1);
}

zvoxelao_vec gtao_multibounce(double ao, zvoxelao_vec rgb)
{
    double x = clamp(ao, 0, 1);
    return (zvoxelao_vec){bounce(x, rgb.x), bounce(x, rgb.y), bounce(x, rgb.z)};
}

uint64_t zvoxelao_digest(zvoxelao_result sample)
{
    double values[] = {sample.ao, sample.bent.x, sample.bent.y, sample.bent.z};
    uint64_t hash = UINT64_C(14695981039346656037);
    for (unsigned i = 0; i < 4; ++i) {
        if (!isfinite(values[i]) || fabs(values[i]) > 1)
            return 0;
        uint32_t word = (uint32_t)(int32_t)round(values[i]*1000000000);
        for (unsigned j = 0; j < 4; ++j) {
            hash = (hash ^ (word & 255u))*UINT64_C(1099511628211);
            word >>= 8;
        }
    }
    return hash;
}
