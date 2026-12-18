/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zwaterwake/zwaterwake.h"
#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

enum { N = 193, M = N / 2 };
static zw_cell water[N*N];
static uint64_t digest = UINT64_C(14695981039346656037);

static void record(double x)
{
    digest = (digest ^ (uint64_t)llround(x * 1e8)) * UINT64_C(1099511628211);
}

static zw_grid pool(size_t sponge)
{
    for (size_t i = 0; i < N*N; ++i)
        water[i] = (zw_cell){.depth = 4};
    return (zw_grid){water, N*N, N, N, sponge, 1, 0.125, 4};
}

static void advance(zw_grid g, int count)
{
    for (int i = 0; i < count; ++i) assert(zw_step(g));
}

static void drop(void)
{
    for (int y = -M; y <= M; ++y)
        for (int x = -M; x <= M; ++x)
            water[(y+M)*N + x+M].eta = exp(-(x*x + y*y) / 18.0);
}

static void propagation(void)
{
    zw_grid g = pool(0);
    advance(g, 256);
    for (int i = 0; i < N*N; ++i) assert(fabs(water[i].eta) == 0);
    drop();
    advance(g, 120);
    double expected = sqrt(g.gravity * water[0].depth) * 120 * g.dt;
    for (int j = 0; j < 16; ++j) {
        double angle = j * acos(-1) / 8, peak = 0, radius = 0;
        for (int i = 0; i < M; ++i) {
            int x = (int)round(i*cos(angle)), y = (int)round(i*sin(angle));
            double z = water[(M+y)*N + M+x].eta;
            if (z > peak) {
                peak = z;
                radius = hypot(x, y) * g.dx;
            }
        }
        assert(fabs(radius - expected) < 0.05 * expected);
        record(peak);
    }
    for (int i = 0; i < N; ++i)
        assert(fabs(water[M*N+i].eta - water[i*N+M].eta) < 1e-13);
}

static double energy(size_t sponge)
{
    zw_grid g = pool(sponge);
    drop();
    advance(g, 340);
    double sum = 0;
    for (int i = 0; i < N*N; ++i) {
        zw_cell c = water[i];
        sum += g.gravity*c.eta*c.eta + (c.qx*c.qx + c.qy*c.qy) / c.depth;
    }
    record(sum);
    return sum;
}

static void kelvin(void)
{
    double angle = asin(1.0/3);
    zw_hull ship = {.speed = 1};
    double zc, distance = sqrt(8.0);
    double gravity = 2 * acos(-1) / (distance * sqrt(1.5) * 0.75);
    assert(zw_kelvin(ship, gravity, 1, -distance, 1, &zc) && fabs(zc-1) < 1e-14);
    assert(zw_kelvin(ship, gravity, 1, -distance, nextafter(1, 2), &zc) && zc == 0);
    assert(fabs(angle * 180 / acos(-1) - 19.4712) < 0.0001);
    for (int i = 1; i <= 7; ++i) {
        zw_hull h = {1, 2, 1.23*i, i*0.75};
        double cs = cos(h.heading), sn = sin(h.heading);
        double aft = 2 * acos(-1) * h.speed*h.speed / (9.81 * sqrt(1.5) * 0.75);
        for (int sign = -1; sign <= 1; sign += 2) {
            double z, side = sign * aft * tan(angle + 1e-10);
            assert(zw_kelvin(h, 9.81, 2, h.x-aft*cs-side*sn, h.y-aft*sn+side*cs, &z));
            assert(z == 0);
            side = sign * aft * tan(angle - 1e-10);
            assert(zw_kelvin(h, 9.81, 2, h.x-aft*cs-side*sn, h.y-aft*sn+side*cs, &z));
            assert(fabs(z - 2) < 1e-8);
            record(z);
        }
        double z;
        assert(zw_kelvin(h, 9.81, 2, h.x+cs, h.y+sn, &z) && z == 0);
        assert(zw_kelvin(h, 9.81, 2, h.x-aft*cs, h.y-aft*sn, &z));
        assert(fabs(z - cos(9.81*aft/(h.speed*h.speed))) < 1e-12);
        record(z);
    }
}

static void coupling(void)
{
    zw_grid g = pool(0);
    zw_hull h = {1.25, 2.5, 0, 2};
    assert(zw_stamp(g, h, 4));
    assert(water[2*N+1].eta == 1.5);
    assert(zw_stamp(g, h, -4));
    h.x += h.speed*g.dt;
    assert(zw_stamp(g, h, 4));
    double sum = 0;
    for (int i = 0; i < N*N; ++i) sum += water[i].eta;
    assert(sum == 4);
    for (int i = 0; i < N*N; ++i)
        water[i].eta = 2*(i%N) - (i/N);
    zw_sample s;
    assert(zw_measure(g, h, 2, 1000, &s));
    assert(s.eta == 0.5 && s.sx == 2 && s.sy == -1);
    assert(s.nx == -2*s.nz && s.ny == s.nz && fabs(s.nz - 1/sqrt(6)) < 1e-14);
    assert(s.pitch == atan(2) && s.roll == atan(-1) && s.drag == 16000);
    record(s.drag);
    zw_hull center = {2, 2, 0, 1};
    assert(zw_measure(g, center, 1, 1, &s) && s.sx == 2 && s.sy == -1);
    h.heading = acos(-1);
    assert(zw_measure(g, h, 2, 1000, &s) && s.drag == 0);
    water[0] = (zw_cell){.depth = 2, .eta = 1};
    water[1].eta = 0;
    assert(zw_step(g) && water[0].qx == 1.5);
}

static void guards(void)
{
    zw_grid g = pool(0);
    zw_hull h = {.speed = 1};
    double z = 1;
    assert(!zw_kelvin(h, 1, 1, NAN, 0, &z) && z == 1);
    assert(!zw_kelvin(h, 1, 1, 0, 0, NULL));
    assert(!zw_measure(g, h, 1, 1, NULL));
    assert(!zw_measure(g, h, 1, 1, (zw_sample *)(void *)(water+1)));
    assert(!zw_stamp(g, h, DBL_MAX));
    water[0].eta = 1e60;
    assert(!zw_stamp(g, h, 1e30) && water[0].eta == 1e60);
    water[0].eta = 0;
    water[0].qx = 1e99;
    assert(!zw_step(g) && water[0].qx == 1e99);
    water[0].qx = 0;
    h.x = NAN;
    assert(!zw_stamp(g, h, 1));
    g.dt = sqrt(0.5) / 4;
    assert(zw_step(g));
    g.dt = nextafter(g.dt, 1);
    assert(!zw_step(g));
    g.dt = 0.125;
    water[0].eta = 1;
    zw_cell *last = water + N*N - 1;
    double bad[] = {0, -1, NAN, DBL_MAX, 9};
    for (size_t i = 0; i < sizeof bad / sizeof *bad; ++i) {
        last->depth = bad[i];
        assert(!zw_step(g) && water[0].eta == 1 && water[0].qx == 0);
    }
    last->depth = 4;
    last->eta = NAN;
    assert(!zw_step(g));
    last->eta = 0;
    g.capacity--;
    assert(!zw_step(g));
    g.width = g.capacity = SIZE_MAX;
    assert(!zw_step(g));
    g = pool(0);
    g.cells = NULL;
    assert(!zw_step(g));
}

int main(void)
{
    propagation();
    double rigid = energy(0);
    double absorbed = energy(28);
    assert(rigid > 0 && absorbed < 0.1 * rigid);
    kelvin();
    coupling();
    guards();
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
