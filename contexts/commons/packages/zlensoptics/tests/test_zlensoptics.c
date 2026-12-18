/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zlensoptics/zlensoptics.h"
#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

static const zl_surface pair[] = {
    {50, 5, 15, {1.5, 60}}, {-50, 0, 15, {1, 0}}
};
static const zl_lens lens = {pair, 2, 2, {1, 0}};
static const double green = 587.56;
static uint64_t digest = UINT64_C(14695981039346656037);

static void record(double v)
{
    uint64_t value = (uint64_t)llround(v * 1e7);
    for (unsigned i = 0; i < 8; ++i) {
        digest = (digest ^ (uint8_t)value) * UINT64_C(1099511628211);
        value >>= 8;
    }
}

static zl_system cardinal(void)
{
    zl_system s;
    assert(zl_analyse(lens, green, &s) == ZL_OK);
    double n = 1.5, r = 50, d = 5;
    double power = (n-1)*(2/r - (n-1)*d/(n*r*r));
    assert(fabs(s.efl - 1/power) < 1e-11);
    zl_matrix m = s.matrix;
    assert(fabs(m.a*m.d - m.b*m.c - 1) < 1e-12);
    assert(fabs(s.bfd - (1 - d*(n-1)/(n*r))/power) < 1e-11);
    assert(fabs(s.front_plane + s.back_plane) < 1e-12);
    assert(fabs(s.bfd - s.efl - s.back_plane) < 1e-12);
    assert(s.stop == 0 && s.entrance == 0 && s.f_number == s.efl/30);
    zl_lens first = lens;
    first.count = 1;
    assert(zl_abcd(first, green, &m) == ZL_OK);
    assert(fabs(m.a*m.d - m.b*m.c - 1/n) < 1e-12);
    record(s.efl);
    record(s.bfd);
    return s;
}

static void rays(zl_system s)
{
    zl_ray ray = {0.0003, 0.0004, -2, 0, 0, 1}, hit;
    assert(zl_trace(lens, green, ray, &hit) == ZL_OK);
    double bfd = hit.z - 5 - hit.x*hit.dz/hit.dx;
    assert(fabs(bfd - s.bfd) < 1e-6);
    assert(fabs(hit.y - hit.x*hit.dy/hit.dx) < 1e-12);
    ray.x = 12;
    ray.y = 0;
    assert(zl_trace(lens, green, ray, &hit) == ZL_OK);
    double marginal = hit.z - 5 - hit.x*hit.dz/hit.dx;
    assert(marginal > 0 && marginal < bfd - 1);
    record(marginal);
    ray.x = 16;
    assert(zl_trace(lens, green, ray, &hit) == ZL_CLIPPED);
    ray.x = 60;
    assert(zl_trace(lens, green, ray, &hit) == ZL_MISS);
}

static void stops(void)
{
    const zl_surface elements[] = {
        {50, 5, 12, {1.5, 0}}, {0, 2, 3, {1.5, 0}}, {-50, 0, 12, {1, 0}}
    };
    zl_lens triplet = {elements, 3, 3, {1, 0}};
    zl_system s;
    assert(zl_analyse(triplet, green, &s) == ZL_OK);
    assert(s.stop == 1 && fabs(s.entrance - 5/1.45) < 1e-12);
    assert(fabs(s.exit + 2/1.48) < 1e-12);
    assert(fabs(s.diameter - 6/(1 - 0.05/1.5)) < 1e-12);
    assert(fabs(s.exit_diameter - 6/(1 - 0.02/1.5)) < 1e-12);
    zl_ray r = {4, 0, -1, 0, 0, 1};
    assert(zl_trace(triplet, green, r, &r) == ZL_CLIPPED);
    assert(r.z == -1);
    zl_surface flat = {0, 0, 10, {1, 0}};
    zl_lens plane = {&flat, 1, 1, {1.5, 0}};
    r = (zl_ray){0, 0, -1, 0.8, 0, 0.6};
    assert(zl_trace(plane, green, r, &r) == ZL_TIR);
    r.dx = 0.3;
    r.dz = sqrt(1 - r.dx*r.dx);
    assert(zl_trace(plane, green, r, &r) == ZL_OK);
    assert(fabs(r.dx - 0.45) < 1e-12);
    assert(zl_analyse(plane, green, &s) == ZL_RANGE);
    record(r.dx);
}

static void focus(zl_system s)
{
    zl_colour c;
    assert(zl_rgb(lens, 1000, 100, &c) == ZL_OK);
    assert(c.sensor[2] < c.sensor[1] && c.sensor[1] < c.sensor[0]);
    assert(c.longitudinal < 0 && c.lateral > 0);
    double red, blue;
    assert(zl_index(pair[0].after, 656.27, &red) == ZL_OK);
    assert(zl_index(pair[0].after, 486.13, &blue) == ZL_OK);
    assert(fabs(blue - red - 0.5/60) < 1e-14);
    zl_focus f;
    assert(zl_pull(s, 1000, c.sensor[1], 0.03, &f) == ZL_OK);
    assert(f.coc == 0 && f.sensor == c.sensor[1]);
    assert(zl_pull(s, f.hyperfocal, s.bfd, 0.03, &f) == ZL_OK);
    assert(fabs(s.diameter*fabs(s.matrix.a + f.sensor*s.matrix.c) - 0.03) < 1e-12);
    assert(zl_thin(50, 2, 100, 101, 0.025, &f) == ZL_OK);
    assert(f.sensor == 100 && f.coc == 0.25 && f.hyperfocal == 50050);
    record(c.longitudinal);
    record(c.lateral);
    record(f.hyperfocal);
}

static void guards(void)
{
    zl_lens bad = lens;
    zl_system s = {.efl = 47};
    assert(zl_analyse(bad, green, NULL) == ZL_INVALID);
    bad.count = 3;
    assert(zl_analyse(bad, green, &s) == ZL_CAPACITY);
    bad.capacity = SIZE_MAX;
    assert(zl_analyse(bad, green, &s) == ZL_CAPACITY);
    bad.surfaces = NULL;
    assert(zl_analyse(bad, green, &s) == ZL_INVALID);
    union { zl_surface a[2]; zl_system result; } u = {.a = {pair[0], pair[1]}};
    bad = (zl_lens){u.a, 2, 2, {1, 0}};
    assert(zl_analyse(bad, green, &u.result) == ZL_ALIAS);
    u.a[0].radius = NAN;
    assert(zl_analyse(bad, green, &s) == ZL_INVALID);
    assert(zl_analyse(lens, NAN, &s) == ZL_INVALID);
    u.a[0] = (zl_surface){1, DBL_MAX, 1, {0.1, 0}};
    assert(zl_analyse(bad, green, &s) == ZL_RANGE);
    assert(s.efl == 47);
    zl_ray r = {0};
    assert(zl_trace(lens, green, r, &r) == ZL_INVALID);
    zl_focus f;
    assert(zl_thin(50, 2, 50, 50, 0.03, &f) == ZL_RANGE);
    assert(zl_thin(50, 2, 100, 50, DBL_MIN, &f) == ZL_RANGE);
}

int main(void)
{
    zl_system s = cardinal();
    rays(s);
    stops();
    focus(s);
    guards();
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
