// SPDX-License-Identifier: Apache-2.0
#include <zterrain/zterrain.h>
#include <assert.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

enum { N = 65, SIZE = N * N, NODES = (SIZE - 2 * N) / 3 };
static double heights[SIZE], copy[SIZE];
static ztr_grid grid = {heights, SIZE, N, 1};
static ztr_bounds nodes[NODES];
static ztr_tree tree;
static ztr_patch patches[1024];
static ztr_camera camera = {{5, 30, 9}, 500, 2, NULL, 0};

static void erosion(void)
{
    ztr_grid other = {copy, SIZE, N, 1};
    assert(ztr_generate(grid, 42, 6, 45));
    assert(ztr_generate(other, 42, 6, 45));
    assert(memcmp(copy, heights, sizeof copy) == 0);
    assert(ztr_erode(grid, 71, 2000));
    double delta = 0, cut = 0, fill = 0;
    for (size_t i = 0; i < SIZE; ++i) {
        double d = heights[i] - copy[i];
        assert(isfinite(heights[i]));
        delta += d;
        cut += fmax(0, -d);
        fill += fmax(0, d);
    }
    assert(cut > 100 && fill > 100 && fabs(delta) < 1e-8);
    assert(ztr_erode(other, 71, 2000));
    assert(memcmp(copy, heights, sizeof copy) == 0);
    assert(ztr_digest(grid) == ztr_digest(other));
    printf("cut %.6f fill %.6f net %.3g digest %016" PRIx64 "\n", cut, fill, delta,
           ztr_digest(grid));
}

static void boundaries(void)
{
    for (size_t step = 1; step <= 16; step *= 2) {
        for (size_t z = 0; z < N; z += step) {
            for (size_t x = 0; x < N; x += step) {
                if ((x / step) % 2 && (z / step) % 2)
                    continue;
                size_t i = z * N + x;
                size_t d = (x / step) % 2 ? step : (z / step) % 2 * step * N;
                ztr_vec v;
                assert(ztr_cdlod_morph_vertex(grid, x, z, step, 1, &v));
                assert(fabs(v.y - 0.5 * (heights[i - d] + heights[i + d])) < 1e-6);
            }
        }
    }
}

static bool shared(ztr_patch a, ztr_patch b, bool swap)
{
    size_t x = swap ? a.z : a.x, z = swap ? a.x : a.z;
    size_t u = swap ? b.z : b.x, v = swap ? b.x : b.z;
    if (x + a.span != u && u + b.span != x)
        return false;
    if (z + a.span <= v || v + b.span <= z)
        return false;
    assert(b.span == 2 * a.span);
    size_t edge = x > u ? x : u;
    for (size_t j = z; j <= z + a.span; j += a.span / 2) {
        size_t i = swap ? j : edge, k = swap ? edge : j;
        assert(ztr_morph_factor(grid, camera, a.span, i, k) == 1);
        if (j != z + a.span / 2)
            assert(ztr_morph_factor(grid, camera, b.span, i, k) == 0);
    }
    return true;
}

static void selection(void)
{
    assert(ztr_build(&tree, grid, nodes, NODES));
    size_t count, area = 0, seams = 0;
    assert(ztr_select(&tree, camera, patches, 1024, &count));
    for (size_t i = 0; i < count; ++i) {
        ztr_patch a = patches[i];
        area += a.span * a.span;
        for (size_t j = 0; j < count; ++j) {
            if (a.span >= patches[j].span)
                continue;
            seams += shared(a, patches[j], false);
            seams += shared(a, patches[j], true);
        }
    }
    assert(area == 4096 && seams > 0);
    printf("%zu patches, %zu mixed edges\n", count, seams);
    ztr_camera c = camera;
    c.range = 1;
    c.eye.y = 1000;
    assert(ztr_select(&tree, c, patches, 1024, &count) && !count);
    ztr_plane p = {{1, 0, 0}, -65};
    c = camera;
    c.planes = &p;
    c.plane_count = 1;
    assert(ztr_select(&tree, c, patches, 1024, &count) && !count);
}

static double random_unit(void)
{
    static uint32_t state = 17;
    state = state * 1664525u + 1013904223u;
    return state * 0x1p-32;
}

static double above(ztr_vec o, ztr_vec d, double t)
{
    double h;
    assert(ztr_height(grid, o.x + t * d.x, o.z + t * d.z, &h));
    return o.y + t * d.y - h;
}

static double reference(ztr_vec o, ztr_vec d)
{
    double t = 0;
    while (t < 40 && above(o, d, t) > 0)
        t += 0.005;
    assert(t < 40);
    double lo = t - 0.005;
    for (int i = 0; i < 24; ++i) {
        double mid = 0.5 * (lo + t);
        if (above(o, d, mid) > 0)
            lo = mid;
        else
            t = mid;
    }
    return t;
}

static void rays(void)
{
    for (size_t i = 0; i < SIZE; ++i)
        heights[i] = 5 * sin((i % N) * 0.16) * cos((i / N) * 0.2);
    assert(ztr_build(&tree, grid, nodes, NODES));
    double worst = 0;
    for (int i = 0; i < 500; ++i) {
        ztr_vec o = {16 + 32 * random_unit(), 25, 16 + 32 * random_unit()};
        ztr_vec d = {0.8 * random_unit() - 0.4, -1, 0.8 * random_unit() - 0.4};
        ztr_hit hit;
        double h;
        assert(ztr_raycast(&tree, o, d, 40, &hit));
        assert(ztr_height(grid, hit.point.x, hit.point.z, &h));
        assert(fabs(hit.point.y - h) < 1e-4);
        worst = fmax(worst, fabs(hit.t - reference(o, d)));
    }
    assert(worst < 1e-4);
    printf("500 rays, maximum reference error %.3g\n", worst);
}

// Vertical rays far from the datum: one ulp of 9e11 m exceeds an absolute 1e-4.
static void far_rays(void)
{
    for (size_t i = 0; i < SIZE; ++i)
        heights[i] = 9e11 + 5 * sin((i % N) * 0.16) * cos((i / N) * 0.2);
    assert(ztr_build(&tree, grid, nodes, NODES));
    int hits = 0;
    for (int i = 0; i < 500; ++i) {
        ztr_vec o = {64 * random_unit(), 9e11 + 25, 64 * random_unit()};
        ztr_hit hit;
        hits += ztr_raycast(&tree, o, (ztr_vec){0, -1, 0}, 40, &hit);
    }
    printf("far rays %d/500\n", hits);
    assert(hits == 500);
}

static void special(void)
{
    double h[9] = {0, 1, 0, 1, 0, 0, 0, 0, 0};
    ztr_grid g = {h, 9, 3, 1};
    ztr_tree t;
    ztr_bounds b;
    ztr_hit hit;
    assert(ztr_build(&t, g, &b, 1));
    ztr_vec d = {1, 0, 1};
    assert(ztr_raycast(&t, (ztr_vec){0, 0.375, 0}, d, 1, &hit));
    assert(fabs(hit.t - 0.25) < 1e-12);
    assert(ztr_raycast(&t, (ztr_vec){0, 0.5, 0}, d, 1, &hit));
    assert(fabs(hit.t - 0.5) < 1e-12);
    assert(!ztr_raycast(&t, (ztr_vec){0, 0.6, 0}, d, 1, &hit));
    assert(ztr_raycast(&t, (ztr_vec){2, 1, 2}, (ztr_vec){0, -1, 0}, 1, &hit));
    assert(hit.t == 1);
    assert(ztr_raycast(&t, (ztr_vec){-1, 0.5, 0}, (ztr_vec){1, 0, 0}, 4, &hit));
    assert(hit.t == 1.5);
    h[0] = -0.005;
    h[1] = h[3] = -250000000000;
    h[4] = 500000000000.005;
    assert(ztr_build(&t, g, &b, 1));
    assert(ztr_raycast(&t, (ztr_vec){0, 0, 0}, d, 1, &hit));
    assert(fabs(hit.t - 0.5) < 1e-12);
}

static void surfaces(void)
{
    double h[9];
    ztr_grid g = {h, 9, 3, 2};
    ztr_surface s;
    for (int i = 0; i < 9; ++i)
        h[i] = 4 * (i % 3) + 2 * (i / 3);
    assert(ztr_sample(g, 1, 2, &s));
    assert(s.height == 4 && s.biome == ZTR_CLIFF);
    assert(fabs(s.normal.y - 1 / sqrt(6)) < 1e-12);
    assert(s.normal.x == -2 * s.normal.y && s.normal.z == -s.normal.y);
    for (int j = 0; j < 3; ++j) {
        for (int i = 0; i < 9; ++i)
            h[i] = j * j * 25;
        assert(ztr_sample(g, 4, 0, &s));
        assert(s.biome == (j == 0 ? ZTR_SAND : j == 1 ? ZTR_GRASS : ZTR_SNOW));
    }
}

static void invalid(void)
{
    ztr_grid g = grid;
    g.n = 64;
    assert(!ztr_generate(g, 1, 4, 1));
    g = grid;
    g.cell = 0;
    assert(!ztr_erode(g, 1, 1));
    assert(!ztr_build(&tree, grid, nodes, ztr_node_count(N) - 1));
    size_t n;
    assert(!ztr_select(&tree, camera, patches, 1, &n) && !n);
    for (int i = 0; i < 2; ++i) {
        ztr_camera c = camera;
        c.eye.x = i ? INFINITY : NAN;
        assert(!ztr_select(&tree, c, patches, 1024, &n));
        ztr_hit hit;
        assert(!ztr_raycast(&tree, c.eye, camera.eye, 100, &hit));
        assert(!ztr_raycast(&tree, camera.eye, c.eye, 100, &hit));
    }
    heights[0] = NAN;
    assert(!ztr_build(&tree, grid, nodes, NODES));
}

int main(void)
{
    erosion();
    boundaries();
    selection();
    rays();
    special();
    surfaces();
    invalid();
    far_rays();
    puts("zterrain passed");
    return 0;
}
