/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zbluenoise/zbluenoise.h"
#include <math.h>

typedef struct {
    size_t w, h, n;
    zbn_cell *cell;
} grid;

static double delta(size_t x, size_t span)
{
    return (double)(x < span-x ? x : span-x);
}

static void toggle(grid g, size_t site)
{
    bool on = !g.cell[site].on;
    g.cell[site].on = on;
    size_t sx = site % g.w, sy = site / g.w;
    for (size_t i = 0; i < g.n; ++i) {
        size_t x = i % g.w, y = i / g.w;
        size_t dx = x < sx ? sx-x : x-sx;
        size_t dy = y < sy ? sy-y : y-sy;
        double k = g.cell[dy*g.w+dx].kernel;
        g.cell[i].density += on ? k : -k;
    }
}

static size_t extreme(grid g, bool cluster)
{
    size_t best = 0;
    double score = -INFINITY;
    for (size_t i = 0; i < g.n; ++i) {
        if (g.cell[i].on != cluster) continue;
        double s = cluster ? g.cell[i].density : -g.cell[i].density;
        if (s > score) {
            score = s;
            best = i;
        }
    }
    return best;
}

static void initialize(grid g, uint32_t seed, uint32_t *rank, size_t count)
{
    for (size_t i = 0; i < g.n; ++i) {
        double x = delta(i % g.w, g.w), y = delta(i / g.w, g.h);
        g.cell[i] = (zbn_cell){.kernel = exp(-(x*x+y*y)/1.28)};
        seed = seed * 1664525u + 1013904223u;
        size_t j = ((uint64_t)seed * (i+1)) >> 32;
        if (j != i) rank[i] = rank[j];
        rank[j] = (uint32_t)i;
    }
    for (size_t i = 0; i < count; ++i) toggle(g, rank[i]);
    for (size_t i = 0; i < g.n; ++i) {
        size_t old = extreme(g, true);
        toggle(g, old);
        size_t next = extreme(g, false);
        if (g.cell[old].density - g.cell[next].density <= 1e-13) next = old;
        toggle(g, next);
        if (old == next) break;
    }
    for (size_t i = 0; i < g.n; ++i) g.cell[i].initial = g.cell[i].on;
}

static void restore(grid g, bool complement)
{
    for (size_t i = 0; i < g.n; ++i) {
        if (complement) g.cell[i].initial = !g.cell[i].on;
        g.cell[i].density = 0;
        g.cell[i].on = false;
    }
    for (size_t i = 0; i < g.n; ++i)
        if (g.cell[i].initial) toggle(g, i);
}

static void assign(grid g, uint32_t *rank, size_t r, bool cluster)
{
    size_t site = extreme(g, cluster);
    rank[site] = (uint32_t)r;
    toggle(g, site);
}

bool zbn_mask(size_t width, size_t height, uint32_t seed,
              uint32_t *rank, size_t capacity, zbn_cell *work, size_t cells)
{
    if (!rank || !work || !width || !height || width > UINT32_MAX / height)
        return false;
    size_t n = width * height;
    if (n > capacity || n > cells || n > SIZE_MAX / sizeof *work) return false;
    uintptr_t a = (uintptr_t)rank, b = (uintptr_t)work;
    if (a <= b ? b-a < n*sizeof *rank : a-b < n*sizeof *work) return false;

    grid g = {width, height, n, work};
    size_t count = (n-1)/10 + 1;
    initialize(g, seed, rank, count);
    for (size_t i = count; i; --i) assign(g, rank, i-1, true);
    restore(g, false);
    size_t half = n/2 + n%2;
    for (size_t i = count; i < half; ++i) assign(g, rank, i, false);
    restore(g, true);
    for (size_t i = half; i < n; ++i) assign(g, rank, i, true);
    return true;
}
