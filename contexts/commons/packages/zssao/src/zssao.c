/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zssao/zssao.h"
#include <float.h>
#include <math.h>
#include <stdint.h>

static const double pi = 3.14159265358979323846;

static bool positive(double x)
{
    return isfinite(x) && x > 0;
}

static bool unit_interval(double x)
{
    return x >= 0 && x <= 1;
}

static double dot(zssao_vec a, zssao_vec b)
{
    return a.x*b.x + a.y*b.y + a.z*b.z;
}

static zssao_vec unit(zssao_vec a)
{
    double d = hypot(hypot(a.x, a.y), a.z);
    return (zssao_vec){a.x/d, a.y/d, a.z/d};
}

typedef struct { const void *ptr; size_t stride; } span;

static bool separate(const span *buffers, size_t count, size_t n)
{
    for (size_t i = 0; i < count; ++i) {
        uintptr_t start = (uintptr_t)buffers[i].ptr;
        size_t bytes = n * buffers[i].stride;
        if (!buffers[i].ptr || start > UINTPTR_MAX - bytes) return false;
        for (size_t j = 0; j < i; ++j) {
            uintptr_t other = (uintptr_t)buffers[j].ptr;
            if (other < start + bytes && start < other + n*buffers[j].stride)
                return false;
        }
    }
    return true;
}

static bool valid(zssao_view v, size_t cap, unsigned radius)
{
    if (!v.width || !v.height || v.height > PTRDIFF_MAX / sizeof(zssao_vec) / v.width)
        return false;
    size_t n = v.width*v.height;
    return n <= v.capacity && n <= cap && radius > 0 && radius <= 65535;
}

static bool geometry(zssao_view v)
{
    for (size_t i = 0; i < v.width*v.height; ++i) {
        zssao_vec a = v.normal[i];
        if (!positive(v.depth[i]) || !(a.z >= 0) ||
            !(fabs(dot(a,a) - 1) <= 1e-6)) return false;
    }
    return true;
}

static double blend(double a, double b, double t)
{
    return a + (b-a)*t;
}

static double sample(zssao_view v, size_t i, double dx, double dy)
{
    ptrdiff_t x = i % v.width, y = i / v.width;
    ptrdiff_t u = (ptrdiff_t)floor(dx), w = (ptrdiff_t)floor(dy);
    double a = dx-u, b = dy-w;
    if ((size_t)(x+u+(a>0)) >= v.width || (size_t)(y+w+(b>0)) >= v.height ||
        x+u < 0 || y+w < 0) return 0;
    size_t j = (size_t)(y+w)*v.width + (size_t)(x+u);
    size_t next = j + (b>0 ? v.width : 0);
    return blend(blend(v.depth[j], v.depth[j+(a>0)], a),
                 blend(v.depth[next], v.depth[next+(a>0)], a), b);
}

/* Polar angle from the view axis. The tangent plane supplies the open limit. */
static double horizon(zssao_view v, size_t i, double dx, double dy,
                      double scale, unsigned radius, double limit)
{
    for (unsigned k = 1; k <= radius; ++k) {
        double depth = sample(v, i, dx*k, dy*k);
        if (depth == 0) break;
        limit = fmin(limit, atan2(k*scale, v.depth[i]-depth));
    }
    return limit;
}

typedef struct {
    double light;
    zssao_vec moment;
} integral;

/* Integral of sin(t)^2 from zero to h, avoiding cancellation near zero. */
static double lateral(double h)
{
    if (h < 0.001) return h*h*h*(1.0/3 - h*h/15);
    return 0.5*(h - sin(h)*cos(h));
}

static void side(zssao_view v, size_t i, double dx, double dy, double scale,
                 unsigned radius, integral *sum)
{
    zssao_vec n = v.normal[i];
    double along = n.x*dx + n.y*dy;
    double limit = pi/2 + atan2(along, n.z);
    double h = horizon(v, i, dx, dy, scale, radius, limit);
    double s = sin(h), a = lateral(h), b = 0.5*s*s;
    /* Integrate (along sin(t) + nz cos(t)) sin(t) over the visible arc. */
    sum->light += along*a + n.z*b;
    sum->moment.x += dx*a;
    sum->moment.y += dy*a;
    sum->moment.z += b;
}

static integral integrate(zssao_view v, size_t i, double scale,
                          unsigned radius, unsigned slices)
{
    integral sum = {0};
    for (unsigned k = 0; k < slices; ++k) {
        double angle = pi*(k+0.5)/slices;
        double x = cos(angle), y = sin(angle);
        side(v, i, x, y, scale, radius, &sum);
        side(v, i, -x, -y, scale, radius, &sum);
    }
    sum.light /= slices;
    return sum;
}

bool zssao_compute(zssao_view v, double scale, unsigned radius,
                   unsigned slices, double *visibility, zssao_vec *bent,
                   size_t capacity)
{
    if (!valid(v, capacity, radius) || !positive(scale) ||
        scale > DBL_MAX/(radius+1.0) || slices < 2 || slices > 65535) return false;
    size_t n = v.width*v.height;
    span buffers[] = {{v.depth,sizeof(double)}, {v.normal,sizeof(zssao_vec)},
                      {visibility,sizeof(double)}, {bent,sizeof(zssao_vec)}};
    if (!separate(buffers, 4, n) || !geometry(v)) return false;
    for (size_t i = 0; i < n; ++i) {
        integral r = integrate(v, i, scale, radius, slices);
        visibility[i] = fmin(1, fmax(0, r.light));
        bent[i] = r.moment.z > 0 ? unit(r.moment) : unit(v.normal[i]);
    }
    return true;
}

double zssao_bounce(double v, double rho)
{
    if (!unit_interval(v) || !unit_interval(rho)) return NAN;
    if (rho == 0 || v == 0 || v == 1) return v;
    double a = 2.0404*rho - 0.3324;
    double b = -4.7951*rho + 0.6417;
    double c = 2.7552*rho + 0.6903;
    return fmin(1, fmax(nextafter(v, 1), ((a*v + b)*v + c)*v));
}

typedef struct { double space, depth, normal; } widths;

static double gaussian(double delta, double sigma)
{
    double r = delta/sigma;
    return exp(-0.5*r*r);
}

static double weight(zssao_view v, size_t i, size_t j, double delta, widths w)
{
    zssao_vec a = v.normal[i], b = v.normal[j];
    double chord = hypot(hypot(a.x-b.x, a.y-b.y), a.z-b.z);
    return gaussian(delta,w.space) * gaussian(v.depth[i]-v.depth[j],w.depth)
           * gaussian(chord,w.normal);
}

static void pass(zssao_view v, const double *in, double *out, unsigned radius,
                 widths w, bool vertical)
{
    size_t stride = vertical ? v.width : 1;
    size_t extent = vertical ? v.height : v.width;
    for (size_t i = 0; i < v.width*v.height; ++i) {
        size_t p = (i/stride)%extent;
        size_t lo = p > radius ? p-radius : 0;
        size_t hi = p+radius < extent ? p+radius : extent-1;
        double total = 0, sum = 0;
        for (size_t k = lo; k <= hi; ++k) {
            size_t j = i - p*stride + k*stride;
            double f = weight(v, i, j, (double)k-(double)p, w);
            total += f;
            sum += f*in[j];
        }
        out[i] = sum/total;
    }
}

bool zssao_filter(zssao_view v, const double *input, double *scratch,
                  double *output, size_t capacity, unsigned radius,
                  double spatial_sigma, double depth_sigma, double normal_sigma)
{
    if (!valid(v, capacity, radius) || !positive(spatial_sigma) ||
        !positive(depth_sigma) || !positive(normal_sigma)) return false;
    size_t n = v.width*v.height;
    span buffers[] = {{v.depth,sizeof(double)}, {v.normal,sizeof(zssao_vec)},
                      {input,sizeof(double)}, {scratch,sizeof(double)}, {output,sizeof(double)}};
    if (!separate(buffers, 5, n) || !geometry(v)) return false;
    for (size_t i = 0; i < n; ++i)
        if (!unit_interval(input[i])) return false;
    widths w = {spatial_sigma, depth_sigma, normal_sigma};
    pass(v, input, scratch, radius, w, false);
    pass(v, scratch, output, radius, w, true);
    return true;
}
