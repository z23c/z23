/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zheterovol/zheterovol.h"
#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

static uint64_t digest = UINT64_C(14695981039346656037);

static void record(uint64_t value)
{
    for (int i = 0; i < 8; ++i) {
        digest = (digest ^ (uint8_t)value) * UINT64_C(1099511628211);
        value >>= 8;
    }
}

static double ramp(zh_vec p, const void *ctx)
{
    const double *ab = ctx;
    return ab[0] + ab[1] * p.v[2];
}

static const zh_ray axis = {{{0.5, 0.5, 0}}, {{0, 0, 2}}, 2};

static void means(zh_grid grid, zh_ray ray, double expected, double tolerance)
{
    double ratio = 0, escape = 0;
    const unsigned n = 120000;
    for (unsigned i = 0; i < n; ++i) {
        zh_sample a = zh_ratio(&grid, ray, i);
        zh_sample b = zh_delta(&grid, ray, i + n);
        assert(a.status == ZH_EXIT && a.weight >= 0 && a.weight <= 1);
        assert(b.status == ZH_EXIT || b.status == ZH_HIT);
        assert(b.distance >= 0 && b.distance <= ray.length);
        ratio += a.weight;
        escape += b.status == ZH_EXIT;
        record(b.seed);
    }
    assert(fabs(ratio / n / expected - 1) < tolerance);
    assert(fabs(escape / n / expected - 1) < tolerance);
    record((uint64_t)escape);
    record((uint64_t)round(ratio * 1000));
}

static void analytical(void)
{
    double rates[2], ab[] = {0.5, 0};
    zh_grid grid = {{1, 1, 2}, 2, rates, ramp, ab};
    const double ratios[] = {1, 2, 5};
    for (int i = 0; i < 3; ++i) {
        rates[0] = rates[1] = ab[0] * ratios[i];
        means(grid, axis, exp(-ab[0] * axis.length), 0.015);
    }
    ab[0] = 0.1;
    ab[1] = 0.4;
    rates[0] = 0.5;
    rates[1] = 0.9;
    double l = axis.length;
    double exact = exp(-(ab[0] * l + 0.5 * ab[1] * l * l));
    means(grid, axis, exact, 0.02);
    zh_ray back = {{{0, 0, 3}}, {{0, 0, -1}}, 4};
    means(grid, back, exact, 0.02);
}

static double corner(zh_vec p, const void *ctx)
{
    (void)ctx;
    return p.v[2] >= 1 ? 0.5 : 0;
}

static void diagonal(void)
{
    double rates[] = {0, NAN, NAN, NAN, NAN, NAN, NAN, 0.5};
    zh_grid grid = {{2, 2, 2}, 8, rates, corner, NULL};
    zh_ray ray = {{{-1, -1, -1}}, {{1, 1, 1}}, 6};
    means(grid, ray, exp(-0.5 * sqrt(3)), 0.015);
    ray.origin = (zh_vec){{1, 1, 1}};
    ray.direction = (zh_vec){{-1, -1, -1}};
    assert(zh_ratio(&grid, ray, 7).seed == 7);
    assert(zh_delta(&grid, ray, 7).status == ZH_EXIT);
}

static void phase(void)
{
    const double gs[] = {-0.6, 0, 0.7};
    const int n = 50000;
    for (int j = 0; j < 3; ++j) {
        double sum = 0, mean = 0, g = gs[j];
        for (int i = 0; i < n; ++i) {
            double u = (i + 0.5) / n;
            sum += zh_pdf(g, 2 * u - 1);
            double c = zh_cosine(g, u);
            assert(fabs(c) <= 1);
            mean += c;
        }
        assert(fabs(sum * 4 * acos(-1) / n - 1) < 1e-4);
        assert(fabs(mean / n - g) < 1e-4);
        record((uint64_t)round((mean / n + 1) * 1e6));
    }
    assert(fabs(zh_cosine(1e-16, 0.25) + 0.5) < 1e-14);
    assert(isfinite(zh_pdf(nextafter(1, 0), 1)));
    assert(isnan(zh_cosine(1, 0)) && isnan(zh_pdf(-1, 1)));
    assert(isnan(zh_cosine(0, NAN)) && isnan(zh_pdf(0, 2)));
}

static double face(zh_vec point, const void *ctx)
{
    (void)ctx;
    return point.v[0] < 1 ? 0x1p50 : NAN;
}

static void boundary(void)
{
    double rate = 0x1p50;
    zh_grid grid = {{1, 1, 1}, 1, &rate, face, NULL};
    zh_ray ray = {{{0x1.fffffffffffffp-1, 0.5, 0.5}}, {{1, 0, 0}}, 1};
    zh_sample hit = zh_delta(&grid, ray, 0);
    assert(hit.status == ZH_HIT && hit.point.v[0] < 1);
    zh_sample ratio = zh_ratio(&grid, ray, 0);
    assert(ratio.status == ZH_EXIT && ratio.weight == 0);
}

static void guards(void)
{
    double rates[] = {100, 0};
    zh_grid grid = {{1, 1, 2}, 2, rates, ramp, rates};
    assert(zh_delta(&grid, axis, 0).status == ZH_HIT);
    assert(rates[0] == 100 && rates[1] == 0);
    assert(zh_delta(NULL, axis, 0).status == ZH_ERROR);
    grid.capacity = 1;
    assert(zh_ratio(&grid, axis, 0).status == ZH_ERROR);
    grid.capacity = SIZE_MAX;
    grid.n[0] = SIZE_MAX;
    assert(zh_delta(&grid, axis, 0).status == ZH_ERROR);
    grid.n[0] = 0;
    assert(zh_delta(&grid, axis, 0).status == ZH_ERROR);
    grid.n[0] = 1;
    rates[0] = NAN;
    assert(zh_ratio(&grid, axis, 0).status == ZH_ERROR);
    rates[0] = 100;
    grid.context = (double[]){101, 0};
    assert(zh_ratio(&grid, axis, 0).status == ZH_ERROR);
    grid.context = (double[]){NAN, 0};
    assert(zh_delta(&grid, axis, 0).status == ZH_ERROR);
    grid.density = NULL;
    assert(zh_delta(&grid, axis, 0).status == ZH_ERROR);
    grid.density = ramp;
    grid.majorant = NULL;
    assert(zh_delta(&grid, axis, 0).status == ZH_ERROR);
}

static void paths(void)
{
    double rates[] = {100, 100}, ab[] = {100, 0};
    zh_grid grid = {{1, 1, 2}, 2, rates, ramp, ab};
    zh_ray ray = axis;
    ray.length = INFINITY;
    assert(zh_delta(&grid, ray, 0).status == ZH_ERROR);
    ray.length = 1;
    ray.direction.v[2] = 0;
    assert(zh_ratio(&grid, ray, 0).status == ZH_ERROR);
    ray.direction.v[2] = DBL_MAX;
    ray.origin.v[2] = 1;
    zh_vec rgb = {{0.5, 0.25, 0.125}};
    zh_path p = {.ray = ray, .throughput = {{1, 1, 1}}};
    zh_path q = zh_step(&grid, p, rgb, 0.3, 3);
    assert(q.status == ZH_HIT && q.depth == 1);
    q = zh_step(&grid, q, rgb, 0.3, 3);
    assert(q.status == ZH_HIT && q.depth == 2);
    assert(q.throughput.v[1] == 0.0625 && q.throughput.v[2] == 0.015625);
    unsigned hits = 0;
    for (p.seed = 0; p.seed < 20000; ++p.seed) {
        q = zh_step(&grid, p, rgb, 0, 1);
        assert(q.status == ZH_STOP || q.status == ZH_HIT);
        hits += q.status == ZH_HIT;
        assert(q.throughput.v[1] == (q.status == ZH_HIT ? 0.5 : 0));
    }
    assert(hits > 9700 && hits < 10300);
    record(hits);
    p.depth = SIZE_MAX;
    assert(zh_step(&grid, p, rgb, 0, 1).status == ZH_ERROR);
    ray.origin.v[0] = NAN;
    assert(zh_ratio(&grid, ray, 1).status == ZH_ERROR);
}

int main(void)
{
    analytical();
    diagonal();
    phase();
    boundary();
    guards();
    paths();
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
