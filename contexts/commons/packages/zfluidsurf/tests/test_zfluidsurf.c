/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#undef NDEBUG
#include <assert.h>
#include "zfluidsurf/zfluidsurf.h"
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

static uint64_t digest = UINT64_C(14695981039346656037);

static void record(double x)
{
    digest ^= (uint64_t)llround(x * 1e9);
    digest *= UINT64_C(1099511628211);
}

static double det(const zfs_matrix a)
{
    return a[0][0]*(a[1][1]*a[2][2]-a[1][2]*a[2][1])
         - a[0][1]*(a[1][0]*a[2][2]-a[1][2]*a[2][0])
         + a[0][2]*(a[1][0]*a[2][1]-a[1][1]*a[2][0]);
}

static void sphere(void)
{
    zfs_point p = {0};
    zfs_kernel k;
    assert(zfs_fit(&p, 1, 2, 0.7, 4, &k, 1));
    for (int i = 0; i < 3; ++i)
        for (int j = 0; j < 3; ++j)
            assert(fabs(k.G[i][j] - (i == j ? 0.5 : 0)) < 1e-12);
    zfs_sample s, grid[125];
    assert(zfs_eval(&k, 1, (zfs_point){{1,0,0}}, &s));
    assert(fabs(s.field - 0.25/acos(-1)) < 1e-14);
    assert(fabs(s.gradient.v[0] + 3*s.field) < 1e-14);
    assert(s.normal.v[0] == 1);
    zfs_grid g = {{{-2,-2,-2}}, {5,5,5}, 1, s.field, 1.5};
    assert(zfs_raster(&k, 1, g, grid, 125));
    assert(grid[62].distance == -1);
    assert(grid[63].distance == 0 && grid[64].distance == 1);
    assert(grid[0].distance == 1.5 && grid[62].normal.v[0] == 0);
    for (int i = 0; i < 125; ++i) record(grid[i].distance);
    g.size[0] = 2;
    g.size[1] = g.size[2] = 1;
    g.origin = p;
    g.step = 2;
    assert(zfs_raster(&k, 1, g, grid, 2));
    assert(fabs(grid[0].distance + 1.5) < 1e-12);
    assert(fabs(grid[1].distance - 0.5) < 1e-12);
}

enum { side = 15, count = side*side };

static double ripple(const zfs_kernel *k)
{
    double low = 1, high = 0;
    for (int x = 0; x <= 8; ++x)
        for (int z = 0; z <= 8; ++z) {
            double lo = 0, hi = 1;
            for (int i = 0; i < 45; ++i) {
                double y = (lo+hi)/2;
                zfs_sample s;
                assert(zfs_eval(k, count, (zfs_point){{x/16.,y,z/16.}}, &s));
                if (s.field > 0.8) lo = y;
                else hi = y;
            }
            assert(lo > 0 && hi < 1);
            low = fmin(low,lo);
            high = fmax(high,lo);
            record(lo);
        }
    return high-low;
}

static void sheet(void)
{
    zfs_point p[count];
    zfs_kernel k[count];
    for (int i = 0; i < count; ++i)
        p[i] = (zfs_point){{(i%side-7)*0.5,0,(i/side-7)*0.5}};
    assert(zfs_fit(p, count, 1, 0.5, 1, k, count));
    double iso = ripple(k);
    double volume = 4*acos(-1)/(3*det(k[count/2].G));
    assert(zfs_fit(p, count, 1, 0.5, 4, k, count));
    const zfs_kernel *c = &k[count/2];
    assert(c->raw[1][1] == 0 && c->covariance[1][1] > 0);
    assert(c->covariance[1][1] < c->covariance[0][0]);
    assert(c->G[1][1] > c->G[0][0] && c->G[1][1] > c->G[2][2]);
    assert(hypot(c->G[0][1], c->G[2][1]) < 1e-10);
    for (int i = 0; i < count; ++i) {
        assert(fabs(4*acos(-1)/(3*det(k[i].G)) - volume) < 1e-12);
        const double (*a)[3] = k[i].covariance;
        double max = (a[0][0]+a[2][2]+hypot(a[0][0]-a[2][2],2*a[0][2]))/2;
        assert(a[0][0] > 0 && a[1][1] > 0 && det(a) > 0);
        assert(max/a[1][1] <= 4+1e-12);
    }
    double flat = ripple(k);
    assert(flat < iso);
}

static void gradient(const zfs_kernel *k)
{
    zfs_point p = {{0.2,-0.3,0.4}};
    zfs_sample s, a, b;
    assert(zfs_eval(k, 1, p, &s));
    assert(s.field > 0);
    for (int i = 0; i < 3; ++i) {
        zfs_point x = p;
        x.v[i] -= 1e-6;
        assert(zfs_eval(k, 1, x, &a));
        x.v[i] += 2e-6;
        assert(zfs_eval(k, 1, x, &b));
        assert(fabs((b.field-a.field)/2e-6 - s.gradient.v[i]) < 1e-9);
        record(s.gradient.v[i]);
    }
}

static void cluster(void)
{
    zfs_point p[3] = {{{0}},{{1,2,2}},{{-1,-2,-2}}};
    zfs_kernel k[3];
    assert(zfs_fit(p, 3, 3, 0.5, 6, k, 3));
    gradient(k);
    for (int i = 0; i < 3; ++i) {
        double v = 0;
        for (int j = 0; j < 3; ++j) {
            assert(k->covariance[i][j] == k->covariance[j][i]);
            double expected = (i == j ? 1. : 0.) + 5*p[1].v[i]*p[1].v[j]/9;
            assert(fabs(k->covariance[i][j] - expected*21/22) < 1e-12);
            v += k->G[i][j]*p[1].v[j];
        }
        assert(fabs(v - p[1].v[i]*cbrt(6)/18) < 1e-12);
        record(v);
    }
    assert(fabs(k[1].center.v[0] - (1-0.5*7/15)) < 1e-12);
    p[1] = p[2] = p[0];
    assert(zfs_fit(p, 3, 1, 1, 6, k, 3));
    assert(k->G[0][0] == 1);
}

static void guards(void)
{
    zfs_kernel k;
    zfs_point p = {0};
    zfs_sample s;
    zfs_grid g = {{{0}}, {1,1,1}, 1, 1, 1};
    assert(zfs_fit(NULL, 0, 1, 0, 1, NULL, 0));
    assert(zfs_raster(NULL, 0, g, &s, 1) && s.distance == 1);
    assert(!zfs_fit(NULL, 1, 1, 0, 1, &k, 1));
    assert(!zfs_fit(&p, 1, 1, 0, 1, NULL, 1));
    assert(!zfs_fit(&p, 1, 1, 0, 1, &k, 0));
    assert(!zfs_fit(&k.center, 1, 1, 0, 1, &k, 1));
    assert(!zfs_fit(&p, SIZE_MAX, 1, 0, 1, &k, SIZE_MAX));
    assert(!zfs_fit(&p, 1, DBL_MAX, 0, 1, &k, 1));
    assert(!zfs_fit(&p, 1, 1, NAN, 1, &k, 1));
    assert(!zfs_fit(&p, 1, 1, 0, NAN, &k, 1));
    p.v[2] = NAN;
    assert(!zfs_fit(&p, 1, 1, 0, 1, &k, 1));
    assert(!zfs_eval(NULL, 0, p, &s));
    assert(!zfs_raster(NULL, 0, g, &s, 0));
    assert(!zfs_raster(&k, 1, g, (void *)&k, 1));
    g.size[2] = SIZE_MAX;
    g.size[0] = 2;
    assert(!zfs_raster(NULL, 0, g, &s, SIZE_MAX));
}

int main(void)
{
    sphere();
    sheet();
    cluster();
    guards();
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
