/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zmetropolis/zmetropolis.h"
#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

static zm_hit peaks(double x, double y, double z, double w)
{
    double t = (x - 0.5) * 10000;
    double d = fabs(t) - 3;
    double light = fabs(d) <= 3 ? exp(-0.5 * d * d) : 0;
    size_t bin = (t >= -3) + (t >= 0) + (t >= 3);
    return (zm_hit){light * (1 + 0.02 * (y + z + w - 1.5)), bin};
}

static zm_hit scene(zm_view *v, const void *context)
{
    (void)context;
    double x = zm_get(v, 0);
    double y = zm_get(v, 1);
    double z = zm_get(v, 2);
    return peaks(x, y, z, zm_get(v, 3));
}

static const zm_config config = {4, 4, 0.08, 0.00002, 0.002, 1, scene, NULL};

static double random01(uint64_t *s)
{
    *s ^= *s >> 12;
    *s ^= *s << 25;
    *s ^= *s >> 27;
    return (double)((*s * UINT64_C(2685821657736338717)) >> 11) * 0x1p-53;
}

static double plain(uint64_t *s, size_t count)
{
    double total = 0;
    for (size_t i = 0; i < count; ++i) {
        double x = random01(s);
        double y = random01(s);
        double z = random01(s);
        total += peaks(x, y, z, random01(s)).light;
    }
    return total / count;
}

typedef struct { double sum, square; } stats;

static void record(stats *s, double x)
{
    s->sum += x;
    s->square += x * x;
}

static double scatter(stats s, size_t n)
{
    return s.square - s.sum * s.sum / n;
}

static uint64_t profile(void)
{
    enum { runs = 128, seeds = 65536, steps = 4096 };
    double exact = 2e-4 * sqrt(2 * acos(-1)) * erf(3 / sqrt(2));
    double image[4] = {0};
    stats m = {0}, naive = {0};
    uint64_t state = 7417, digest = UINT64_C(14695981039346656037);
    for (size_t r = 0; r < runs; ++r) {
        zm_chain c;
        assert(zm_start(&c, &config, r + 1, seeds, true));
        double film[4] = {0}, sum = 0;
        for (size_t j = 0; j < steps; ++j)
            assert(zm_step(&c, film, 4));
        for (size_t j = 0; j < 4; ++j) {
            image[j] += film[j] / steps / runs;
            sum += film[j] / steps;
        }
        assert(fabs(sum - c.b) < 1e-12);
        record(&m, sum);
        record(&naive, plain(&state, seeds + steps));
        for (unsigned shift = 0; shift < 64; shift += 8)
            digest = (digest ^ (uint8_t)(c.digest >> shift)) * UINT64_C(1099511628211);
    }
    assert(fabs(m.sum / runs / exact - 1) < 0.03);
    for (size_t j = 0; j < 4; ++j)
        assert(fabs(4 * image[j] / exact - 1) < 0.03);
    assert(scatter(m, runs) > 0);
    assert(scatter(naive, runs) > 5 * scatter(m, runs));
#ifdef ZM_REPORT
    printf("exact %.10g measured %.10g variance ratio %.3f\n",
           exact, m.sum / runs, scatter(naive, runs) / scatter(m, runs));
    for (size_t j = 0; j < 4; ++j) printf("bin %zu %.8g\n", j, image[j]);
#endif
    return digest;
}

static zm_hit flat(zm_view *v, const void *context)
{
    double x = zm_get(v, 0);
    assert(x >= 0 && x < 1 && x == zm_get(v, 0));
    return (zm_hit){*(const double *)context, (size_t)(4 * x)};
}

static void constants(void)
{
    double light = 1, image[4] = {0};
    zm_config k = {4, 4, 0.4, 0.001, 0.5, 1, flat, &light};
    zm_chain a, b;
    assert(zm_start(&a, &k, 33, 8, false));
    assert(zm_start(&b, &k, 33, 8, false));
    for (size_t i = 0; i < 100000; ++i)
        assert(zm_step(&a, image, 4));
    assert(zm_burn(&b, 100000));
    assert(zm_rate(&a) == 1 && a.digest == b.digest);
    for (size_t i = 0; i < 4; ++i)
        assert(fabs(image[i] / 25000 - 1) < 0.03);
    k.beta = 0.5;
    assert(zm_start(&b, &k, 111, 1, false));
    double x = b.point.u[0];
    assert(zm_exchange(&a, &b) && a.point.u[0] == x);
    assert(!zm_step(&b, image, 4));
    light = 0;
    k.beta = 1;
    assert(zm_start(&a, &k, 33, 8, false));
    double dark[4] = {0};
    for (size_t i = 0; i < 100; ++i)
        assert(zm_step(&a, dark, 4));
    for (size_t i = 0; i < 4; ++i) assert(dark[i] == 0);
    assert(isfinite(zm_rate(&a)) && a.b == 0);
}

static zm_hit ramp(zm_view *v, const void *context)
{
    (void)context;
    double x = zm_get(v, 0);
    return (zm_hit){x, x >= 0.5};
}

static void independent(void)
{
    zm_config k = config;
    k.large = 1;
    k.target = ramp;
    zm_chain c;
    double film[4] = {0}, ref[4] = {0};
    assert(zm_start(&c, &k, 62, 1, false));
    for (size_t i = 0; i < 10000; ++i) {
        uint64_t z = c.rng + 2 * UINT64_C(0x9e3779b97f4a7c15);
        z = (z ^ (z >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
        z = (z ^ (z >> 27)) * UINT64_C(0x94d049bb133111eb);
        double x = (double)((z ^ (z >> 31)) >> 11) * 0x1p-53;
        ref[x >= 0.5] += x;
        assert(zm_step(&c, film, 4));
        assert(film[0] == ref[0] && film[1] == ref[1]);
    }
}

static zm_hit invalid(zm_view *v, const void *context)
{
    (void)context;
    (void)zm_get(v, ZM_DIM);
    return (zm_hit){1, 0};
}

static void guards(void)
{
    zm_chain c;
    zm_config k = config;
    assert(!zm_start(NULL, &k, 1, 1, false));
    assert(!zm_start(&c, NULL, 1, 1, false));
    assert(!zm_start(&c, &k, 1, 0, false));
    assert(!zm_start(&c, &c.config, 1, 1, false));
    k.dims = 0;
    assert(!zm_start(&c, &k, 1, 1, false));
    k.dims = ZM_DIM + 1;
    assert(!zm_start(&c, &k, 1, 1, false));
    k = config;
    k.large = NAN;
    assert(!zm_start(&c, &k, 1, 1, false));
    k.large = 1.1;
    assert(!zm_start(&c, &k, 1, 1, false));
    k = config;
    k.sigma_min = 0;
    assert(!zm_start(&c, &k, 1, 1, false));
    k.sigma_min = 0.1;
    assert(!zm_start(&c, &k, 1, 1, false));
    k = config;
    k.target = invalid;
    assert(!zm_start(&c, &k, 1, 1, false));
}

static void limits(void)
{
    double light = -1, film[4] = {0};
    zm_config k = {1, 4, 0.5, 0.01, 0.1, 1, flat, &light};
    zm_chain c;
    assert(!zm_start(&c, &k, 1, 1, false));
    light = NAN;
    assert(!zm_start(&c, &k, 1, 1, false));
    light = DBL_MAX;
    assert(!zm_start(&c, &k, 1, 2, false));
    assert(zm_start(&c, &k, 1, 1, false));
    assert(!zm_step(NULL, film, 4));
    assert(!zm_step(&c, NULL, 4));
    assert(!zm_step(&c, film, 3));
    assert(!zm_step(&c, film, SIZE_MAX));
    assert(!zm_step(&c, c.point.u, 4));
    assert(!zm_exchange(&c, &c));
    for (size_t i = 0; i < 4; ++i) film[i] = DBL_MAX;
    assert(!zm_step(&c, film, 4) && c.steps == 0);
    light = -1;
    assert(!zm_step(&c, film, 4));
    c.steps = UINT64_MAX;
    assert(!zm_step(&c, film, 4));
}

/* Half turns are their own inverse on every axis. */
static zm_hit halves(zm_view *v, const void *context)
{
    (void)context;
    if (zm_get(v, 0) < 0.5) {
        double x = zm_get(v, ZM_DIM - 1);
        assert(x >= 0 && x < 1);
        return (zm_hit){2, 0};
    }
    return (zm_hit){1, 1};
}

static void balance(void)
{
    zm_config k = {ZM_DIM, 2, 0, 0.5, 0.5, 1, halves, NULL};
    zm_chain c;
    assert(zm_start(&c, &k, 313, 1, false));
    if (c.point.hit.bin == 1) assert(zm_burn(&c, 1));
    double x = c.point.u[0], y = c.point.u[ZM_DIM - 1];
    size_t rejected = 0, returned = 0;
    for (int i = 0; i < 100; ++i) {
        double film[2] = {0};
        size_t bin = c.point.hit.bin;
        uint64_t time = c.point.time;
        assert(zm_step(&c, film, 2));
        if (bin == 0) {
            assert(film[0] == c.b / 2 && film[1] == c.b / 2);
            assert(c.point.stamp[ZM_DIM - 1] == time);
            if (c.point.time == time) ++rejected;
        } else {
            assert(film[0] == c.b && film[1] == 0);
            assert(c.point.u[0] == x && c.point.u[ZM_DIM - 1] == y);
            ++returned;
        }
    }
    assert(rejected && returned);
}

int main(void)
{
    for (int i = 0; i <= 16; ++i)
        for (int j = 0; j <= 16; ++j)
            assert(i * zm_accept(i, j) == j * zm_accept(j, i));
    assert(zm_accept(0, 0) == 1 && isnan(zm_accept(-1, 1)));
    guards();
    limits();
    constants();
    independent();
    balance();
    printf("%016" PRIx64 "\n", profile());
    return 0;
}
