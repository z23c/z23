/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zvoronoi/zvoronoi.h"
#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

static const zv_input square = {
    .count=1, .corners=4, .domain={{0,0},{1,0},{1,1},{0,1}},
    .sites={{{0,0},0,0},{{1,0},0,1},{{1,1},0,2},{{0,1},0,3}}
};

static bool adjacent(const zv_cell *c, int j)
{
    for (size_t k = 0; k < c->count; ++k)
        if (c->incoming[k] == j) return true;
    return false;
}

static void geometry(void)
{
    zv_input in = square;
    zv_diagram d;
    assert(zv_build(&in,&d));
    const zv_cell *a = d.cells;
    assert(a->count == 4 && a->area == 1);
    assert(a->centroid.x == 0.5 && a->centroid.y == 0.5);
    assert(fabs(d.energy - 2.0/3) < 1e-15);
    in.count = 2;
    in.sites[0].weight = 0.5;
    assert(zv_build(&in,&d));
    assert(a->area == 0.75 && a->centroid.x == 0.375);
    assert(d.cells[1].area == 0.25);
    assert(adjacent(a,1) && adjacent(a+1,0));
    assert(!zv_lloyd(&in,&d));
    in.sites[0].weight = 2;
    assert(zv_build(&in,&d) && a->area == 1 && !d.cells[1].count);
    in.count = 1;
    in.corners = 3;
    assert(zv_build(&in,&d) && a->area == 0.5);
    assert(fabs(a->centroid.x - 2.0/3) < 1e-15);
    in.domain[1] = (zv_point){0,1};
    assert(zv_build(&in,&d) && a->area == 0.5);
    assert(fabs(a->centroid.y - 2.0/3) < 1e-15);
}

static double random_unit(void)
{
    static uint32_t seed = 731;
    seed = seed * 1664525u + 1013904223u;
    return (double)seed / 4294967296.0;
}

static zv_input cloud(double spread)
{
    zv_input in = square;
    in.count = 16;
    for (size_t i = 0; i < in.count; ++i) {
        in.sites[i].p.x = 0.5 + spread*(random_unit()-0.5);
        in.sites[i].p.y = 0.5 + spread*(random_unit()-0.5);
    }
    return in;
}

static void relaxation(zv_input in)
{
    zv_diagram d;
    double last = DBL_MAX;
    for (int k = 0; k < 24; ++k) {
        assert(zv_lloyd(&in,&d));
        double sum = 0;
        for (size_t i = 0; i < in.count; ++i) {
            const zv_cell *c = &d.cells[i];
            sum += c->area;
            for (size_t j = 0; j < c->count; ++j) {
                int n = c->incoming[j];
                if (n >= 0) assert(adjacent(&d.cells[n],(int)i));
            }
        }
        assert(fabs(sum-1) < 1e-11);
        assert(d.energy > 0 && d.energy < last);
        last = d.energy;
    }
}

static double plane(zv_point p)
{
    return 3.725*p.x - 8.14*p.y + 1.61;
}

static void check_plane(const zv_input *in, zv_point q)
{
    double value;
    assert(zv_sibson(in,q,&value));
    assert(fabs(plane(q)-value) < 1e-10);
}

static void interpolation(void)
{
    zv_input in = square;
    in.count = 4;
    double v;
    assert(zv_sibson(&in,(zv_point){0.5,0.5},&v) && v == 1.5);
    assert(zv_sibson(&in,(zv_point){0.25,0.5},&v) && fabs(v-1.5)<1e-14);
    assert(!zv_sibson(&in,(zv_point){1.2,0.4},&v));
    in.sites[1].value = in.sites[3].value = 0;
    in.sites[2].value = 1;
    assert(zv_sibson(&in,(zv_point){0.25,0.375},&v));
    assert(fabs(v-0.09375) < 1e-14);
    zv_input set = cloud(1);
    for (size_t i = 4; i < set.count; ++i) in.sites[i] = set.sites[i];
    in.count = set.count;
    for (size_t i = 0; i < in.count; ++i) in.sites[i].value = plane(in.sites[i].p);
    for (size_t i = 0; i < in.count; ++i) {
        assert(zv_sibson(&in,in.sites[i].p,&v));
        assert(v == in.sites[i].value);
    }
    for (int i = 0; i <= 32; ++i)
        for (int j = 0; j <= 32; ++j)
            check_plane(&in,(zv_point){i/32.0,j/32.0});
    check_plane(&in,(zv_point){0.321,1e-12});
    in.count = 2;
    check_plane(&in,(zv_point){0.27,0});
    in.count = 3;
    check_plane(&in,(zv_point){0.321,0.321-1e-12});
    in.count = 2;
    in.sites[1].p.x = 1e-200;
    in.sites[0].value = 0;
    in.sites[1].value = 1;
    assert(zv_sibson(&in,(zv_point){5e-201,0},&v) && v == 0.5);
}

static void guards(void)
{
    zv_input in = square;
    zv_diagram d;
    double v;
    assert(!zv_build(NULL,&d) && !zv_build(&in,NULL));
    assert(!zv_build(&in,(zv_diagram *)(void *)&in));
    assert(!zv_sibson(&in,in.sites[0].p,&in.sites[0].value));
    assert(!zv_sibson(&in,(zv_point){NAN,0},&v));
    assert(!zv_sibson(&in,(zv_point){0,0},NULL));
    in.count = ZV_SITES+1;
    assert(!zv_build(&in,&d));
    in.count = 2;
    in.corners = SIZE_MAX;
    assert(!zv_build(&in,&d));
    in.corners = 4;
    in.sites[1] = in.sites[0];
    assert(!zv_build(&in,&d) && !zv_sibson(&in,in.sites[0].p,&v));
    in.sites[1].p.x = DBL_MAX;
    assert(!zv_build(&in,&d));
    in.sites[1].p.x = 1;
    in.sites[1].weight = INFINITY;
    assert(!zv_build(&in,&d));
    in.sites[1].weight = 0;
    in.sites[1].value = NAN;
    assert(!zv_sibson(&in,(zv_point){0.5,0},&v));
    in.sites[1].p.x = NAN;
    assert(!zv_build(&in,&d));
    in = square;
    in.domain[1].x = 0;
    assert(!zv_build(&in,&d));
}

int main(void)
{
    geometry();
    relaxation(cloud(1));
    relaxation(cloud(1e-5));
    interpolation();
    guards();
    zv_input in = square;
    zv_diagram d;
    in.count = 4;
    assert(zv_build(&in,&d));
    uint64_t digest = d.digest;
    assert(digest == UINT64_C(0x241bea40aad06f29));
    assert(zv_build(&in,&d) && d.digest == digest);
    in.sites[0].weight = 0.125;
    assert(zv_build(&in,&d) && d.digest != digest);
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
