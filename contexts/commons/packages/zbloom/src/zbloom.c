/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zbloom/zbloom.h"
#include <float.h>
#include <math.h>
#include <stdint.h>

typedef zbloom_plane plane;
static const double limit = DBL_MAX / 64;

static bool valid(plane p)
{
    if (!p.data || !p.width || !p.height || p.width > PTRDIFF_MAX / sizeof(double) / p.height)
        return false;
    size_t n = p.width * p.height;
    return n <= p.capacity && (uintptr_t)p.data <= UINTPTR_MAX - n * sizeof(double);
}

static bool readable(plane p)
{
    if (!valid(p)) return false;
    for (size_t i = 0; i < p.width * p.height; ++i)
        if (!(p.data[i] >= 0 && p.data[i] <= limit)) return false;
    return true;
}

static bool separate(plane a, plane b)
{
    uintptr_t x = (uintptr_t)a.data, y = (uintptr_t)b.data;
    return x + a.width * a.height * sizeof(double) <= y ||
           y + b.width * b.height * sizeof(double) <= x;
}

bool zbloom_bright(plane src, plane dst, double threshold, double knee)
{
    if (!valid(dst) || src.width != dst.width || src.height != dst.height ||
        !(threshold >= 0 && threshold <= limit && knee >= 0 && knee <= threshold) ||
        !readable(src) || !separate(src, dst)) return false;
    for (size_t i = 0; i < src.width * src.height; ++i) {
        double d = src.data[i] - threshold;
        if (d <= -knee) dst.data[i] = 0;
        else if (d >= knee) dst.data[i] = d;
        else dst.data[i] = (d + knee) * ((d + knee) / (4 * knee));
    }
    return true;
}

static size_t wrap(ptrdiff_t x, size_t n)
{
    ptrdiff_t r = x % (ptrdiff_t)n;
    return (size_t)(r < 0 ? r + (ptrdiff_t)n : r);
}

static double sample(plane p, ptrdiff_t x, ptrdiff_t y, double u, double v)
{
    size_t a = wrap(x, p.width), b = wrap(x + 1, p.width);
    size_t c = wrap(y, p.height) * p.width, d = wrap(y + 1, p.height) * p.width;
    return (1-v) * ((1-u)*p.data[c+a] + u*p.data[c+b]) +
           v * ((1-u)*p.data[d+a] + u*p.data[d+b]);
}

static double average(double a, double b, double c, double d, bool karis)
{
    if (!karis) return .25 * (a+b+c+d);
    double wa = 1/(1+a), wb = 1/(1+b), wc = 1/(1+c), wd = 1/(1+d);
    return (wa*a + wb*b + wc*c + wd*d) / (wa+wb+wc+wd);
}

static double down_pixel(plane p, ptrdiff_t x, ptrdiff_t y, bool karis)
{
    double grid[3][3];
    for (int j = 0; j < 3; ++j)
        for (int i = 0; i < 3; ++i)
            grid[j][i] = sample(p, x + 2*i - 2, y + 2*j - 2, .5, .5);
    double inner = average(sample(p, x-1, y-1, .5, .5), sample(p, x+1, y-1, .5, .5),
                           sample(p, x-1, y+1, .5, .5), sample(p, x+1, y+1, .5, .5), karis);

    double weight = karis ? .5 / (1 + inner) : .5;
    double sum = inner * weight, total = weight;
    for (int j = 0; j < 2; ++j) {
        for (int i = 0; i < 2; ++i) {
            double box = average(grid[j][i], grid[j][i+1], grid[j+1][i], grid[j+1][i+1], karis);
            weight = karis ? .125 / (1 + box) : .125;
            sum += box * weight;
            total += weight;
        }
    }
    return fmin(limit, sum / total);
}

static bool pair(plane fine, plane coarse)
{
    return fine.width % 2 == 0 && fine.height % 2 == 0 &&
           fine.width / 2 == coarse.width && fine.height / 2 == coarse.height &&
           separate(fine, coarse);
}

bool zbloom_down(plane src, plane dst, bool karis)
{
    if (!valid(dst) || !readable(src) || !pair(src, dst)) return false;
    for (size_t y = 0; y < dst.height; ++y)
        for (size_t x = 0; x < dst.width; ++x)
            dst.data[y*dst.width+x] = down_pixel(src, 2*x, 2*y, karis);
    return true;
}

static double tent(plane p, size_t x, size_t y)
{
    ptrdiff_t a = (ptrdiff_t)(x/2) - (x%2 == 0);
    ptrdiff_t b = (ptrdiff_t)(y/2) - (y%2 == 0);
    double u = x%2 ? .25 : .75, v = y%2 ? .25 : .75;
    double sum = 0;
    for (int j = -1; j <= 1; ++j)
        for (int i = -1; i <= 1; ++i)
            sum += (i ? .25 : .5) * (j ? .25 : .5) * sample(p, a+i, b+j, u, v);
    return sum;
}

static bool valid_alpha(double alpha)
{
    return alpha >= 0 && alpha <= 1;
}

bool zbloom_up(plane coarse, plane fine, double alpha)
{
    if (!valid_alpha(alpha) || !readable(coarse) ||
        !readable(fine) || !pair(fine, coarse)) return false;
    for (size_t y = 0; y < fine.height; ++y) {
        for (size_t x = 0; x < fine.width; ++x) {
            double *out = &fine.data[y*fine.width+x];
            *out = fmin(limit, (1-alpha) * *out + alpha * tent(coarse, x, y));
        }
    }
    return true;
}

bool zbloom_chain(plane base, double *scratch, size_t capacity,
                  unsigned levels, double alpha, bool karis)
{
    if (!levels || levels >= 64 || !valid_alpha(alpha) || !readable(base)) return false;
    plane mip[64];
    mip[0] = base;
    size_t used = 0;
    for (unsigned i = 1; i <= levels; ++i) {
        plane p = mip[i-1];
        if (p.width % 2 || p.height % 2) return false;
        size_t n = p.width * p.height / 4;
        mip[i] = (plane){NULL, p.width/2, p.height/2, n};
        used += n;
    }
    plane work = {scratch, used, 1, capacity};
    if (!valid(work) || !separate(work, base)) return false;
    for (unsigned i = 1; i <= levels; ++i) {
        mip[i].data = scratch;
        if (!zbloom_down(mip[i-1], mip[i], karis && i == 1)) return false;
        scratch += mip[i].capacity;
    }
    for (unsigned i = levels; i > 0; --i)
        if (!zbloom_up(mip[i], mip[i-1], alpha)) return false;
    return true;
}

static const double pi = 3.14159265358979323846;
/* Circular aperture amplitude 2 J1(x) / x. */
static double airy(double x)
{
    if (x < 14) {
        double term = 1, sum = 1;
        for (int k = 1; k <= 40; ++k) {
            term *= -.25*x*x / (k*(k+1));
            sum += term;
        }
        return sum*sum;
    }

    /* Even and odd terms of the large argument expansion of J1. */
    double p = 1, q = 0, term = 1;
    for (int k = 1; k <= 20; ++k) {
        int m = 2*k-1;
        term *= (4-m*m)/(8*x*k);
        if (k%2) q += term;
        else {
            term = -term;
            p += term;
        }
    }
    double phase = x - .75*pi;
    double amp = p*cos(phase) - q*sin(phase);
    return 8*amp*amp/(pi*x*x*x);
}

/* Evaluate 1 - sinc(x) without subtracting nearly equal values near zero. */
static double sinc_deficit(double x, double sinc)
{
    double z = x*x;
    if (z < 1e-4) return z*(1.0/6 - z*(1.0/120 - z/5040));
    return 1 - sinc;
}

/* Boundary integral of the aperture Fourier transform, divided by area. */
static double intensity(double x, double y, unsigned n, double rotation)
{
    double q2 = x*x + y*y;
    if (!n) return airy(sqrt(q2));
    if (q2 < 1e-16) return 1;
    double step = 2*pi/n, h = sin(step/2), r = cos(step/2);
    double re = 0, im = 0;
    for (unsigned i = 0; i < n; ++i) {
        double angle = rotation + step*i;
        double c = cos(angle), s = sin(angle);
        double normal = x*c + y*s;
        double u = h*(y*c - x*s);
        double sinc = u == 0 ? 1 : sin(u)/u;
        double w = normal * sinc;
        re += w * sin(r*normal);
        double t = sin(.5*r*normal);
        /* Only the unweighted edge normals sum to zero. */
        im -= w * 2*t*t + normal * sinc_deficit(u, sinc);
    }
    double scale = 2/(n*r*q2);
    return (re*scale)*(re*scale) + (im*scale)*(im*scale);
}

static bool optics(zbloom_lens l, int channel)
{
    return channel >= -1 && channel <= 1 &&
           (!l.blades || (l.blades >= 3 && l.blades <= 64)) &&
           fabs(l.rotation) <= 2*pi && l.scale >= 1e-6 && l.scale <= 1e6 &&
           l.dispersion >= 0 && l.dispersion <= .5 &&
           fabs(l.ghost_x) <= 1e6 && fabs(l.ghost_y) <= 1e6;
}

bool zbloom_glare(plane kernel, zbloom_lens lens, int channel)
{
    if (!valid(kernel) || !optics(lens, channel)) return false;
    double wavelength = 1 + channel*lens.dispersion;
    double frequency = lens.scale / wavelength;
    double cx = .5*(kernel.width-1) + lens.ghost_x*wavelength;
    double cy = .5*(kernel.height-1) + lens.ghost_y*wavelength;
    double sum = 0;
    for (size_t y = 0; y < kernel.height; ++y) {
        for (size_t x = 0; x < kernel.width; ++x) {
            double v = intensity((x-cx)*frequency, (y-cy)*frequency, lens.blades, lens.rotation);
            kernel.data[y*kernel.width+x] = v;
            sum += v;
        }
    }
    if (!(sum > 0)) return false;
    for (size_t i = 0; i < kernel.width * kernel.height; ++i)
        kernel.data[i] /= sum;
    return true;
}
