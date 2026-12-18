/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zpoisson/zpoisson.h"
#include <inttypes.h>
#include <stdio.h>

#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <math.h>

enum { cap = 2048, len = 32768 };
static zpoisson_point p[cap];
static size_t w[len];

static double pairs(zpoisson_config c, size_t n)
{
    double least = INFINITY;
    for (size_t i = 0; i < n; ++i) {
        for (size_t j = 0; j < i; ++j) {
            double sum = 0;
            for (unsigned k = 0; k < c.dimensions; ++k) {
                double d = fabs(p[i].x[k] - p[j].x[k]);
                if (c.periodic && d > c.extent[k] / 2) d = c.extent[k] - d;
                sum += d * d;
            }
            double dist = sqrt(sum);
            assert(dist >= fmax(p[i].radius, p[j].radius) - 1e-12);
            least = fmin(least, dist);
        }
    }
    return least;
}

static void tiles(zpoisson_config c, size_t n)
{
    for (int dx = -1; dx <= 1; ++dx)
        for (int dy = -1; dy <= 1; ++dy)
            for (size_t i = 0; i < n; ++i)
                for (size_t j = 0; j < n; ++j) {
                    if (!dx && !dy && i == j) continue;
                    double x = p[i].x[0] - p[j].x[0] + dx * c.extent[0];
                    double y = p[i].x[1] - p[j].x[1] + dy * c.extent[1];
                    assert(sqrt(x*x + y*y) >= c.minimum - 1e-12);
                }
}

static uint64_t scatter(zpoisson_config c)
{
    size_t need = zpoisson_workspace(&c, cap);
    assert(need && need <= len);
    size_t n = zpoisson_generate(&c, p, cap, w, need);
    assert(n > 100 && n < cap);
    zpoisson_stats stats = zpoisson_check(&c, p, n);
    assert(stats.valid && stats.nearest >= c.minimum - 1e-12);
    assert(fabs(pairs(c, n) - stats.nearest) < 1e-12);
    assert(stats.packing > (c.dimensions == 2 ? 0.45 : 0.26));
    if (c.periodic && c.dimensions == 2) tiles(c, n);
    for (size_t i = 0; i < n; ++i) assert(p[i].radius == c.minimum);
    assert(zpoisson_generate(&c, p, cap, w, need) == n);
    assert(zpoisson_check(&c, p, n).digest == stats.digest);
    return stats.digest;
}

static double local(const double x[3], void *context)
{
    return context ? *(double *)context : (x[0] < 10 ? 0.5 : 1.75);
}

static uint64_t adaptive(void)
{
    zpoisson_config c = {.dimensions = 2, .extent = {20, 12}, .minimum = 0.5,
        .radius = local, .periodic = true, .darts = 20000, .seed = 123};
    size_t n = zpoisson_generate(&c, p, cap, w, len);
    assert(n > 200 && n < cap);
    size_t small = 0;
    for (size_t i = 0; i < n; ++i) {
        assert(p[i].radius == local(p[i].x, NULL));
        small += p[i].x[0] < 10;
    }
    assert(n - small > 10 && small > 3 * (n - small));
    zpoisson_stats stats = zpoisson_check(&c, p, n);
    assert(stats.valid && fabs(stats.nearest - pairs(c, n)) < 1e-12);
    double invalid = NAN;
    c.context = &invalid;
    assert(zpoisson_generate(&c, p, cap, w, len) == SIZE_MAX);
    invalid = 0.25;
    assert(zpoisson_generate(&c, p, cap, w, len) == SIZE_MAX);
    return stats.digest;
}

static void guards(zpoisson_config c)
{
    assert(!zpoisson_workspace(NULL, 1));
    assert(!zpoisson_workspace(&c, SIZE_MAX));
    assert(!zpoisson_workspace(&c, 0));
    size_t need = zpoisson_workspace(&c, 2);
    assert(zpoisson_generate(&c, p, 2, w, need - 1) == SIZE_MAX);
    assert(zpoisson_generate(&c, NULL, 2, w, len) == SIZE_MAX);
    assert(zpoisson_generate(&c, p, 2, NULL, len) == SIZE_MAX);
    assert(zpoisson_generate(&c, p, 2, (size_t *)p, need) == SIZE_MAX);
    assert(zpoisson_generate(&c, p, 2, w, SIZE_MAX) == SIZE_MAX);
    p[2].radius = 123;
    assert(zpoisson_generate(&c, p, 2, w, need) == 2);
    assert(p[2].radius == 123);
    p[1] = p[0];
    assert(!zpoisson_check(&c, p, 2).valid);
    p[0].x[0] = NAN;
    assert(!zpoisson_check(&c, p, 1).valid);
    double bad[] = {0, -1, NAN, INFINITY, DBL_MAX, DBL_MIN};
    for (size_t i = 0; i < sizeof(bad) / sizeof(*bad); ++i) {
        zpoisson_config b = c;
        b.minimum = bad[i];
        assert(!zpoisson_workspace(&b, 1));
        b = c;
        b.extent[0] = bad[i];
        assert(!zpoisson_workspace(&b, 1));
    }
    c.dimensions = 3;
    c.extent[0] = c.extent[1] = c.extent[2] = 1e8;
    assert(!zpoisson_workspace(&c, 1));
}

static void extremes(void)
{
    zpoisson_config c = {.dimensions = 3, .extent = {1e-150, 1e-150, 1e150},
                         .minimum = 1e20};
    p[0] = (zpoisson_point){.radius = c.minimum};
    zpoisson_stats stats = zpoisson_check(&c, p, 1);
    assert(stats.valid && stats.packing > 5e209 && stats.packing < 6e209);
    c.dimensions = 2;
    assert(zpoisson_generate(&c, p, 1, w, len) == 1);
    stats = zpoisson_check(&c, p, 1);
    assert(stats.valid && isinf(stats.packing));
}

int main(void)
{
    zpoisson_config c = {.dimensions = 2, .extent = {17.3, 12.7},
                         .minimum = 1, .seed = 42};
    guards(c);
    extremes();
    uint64_t digest = scatter(c);
    c.periodic = true;
    digest ^= scatter(c);
    c.dimensions = 3;
    c.extent[0] = 8.1;
    c.extent[1] = 7.2;
    c.extent[2] = 6.3;
    digest ^= scatter(c);
    c.periodic = false;
    digest ^= scatter(c);
    digest ^= adaptive();
    assert(digest == UINT64_C(0x114c8ef773cb8227));
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
