/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zvoxelao/zvoxelao.h"
#undef NDEBUG
#include <assert.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

static const zvoxelao_vec up = {0, 0, 1};

static void close_to(double a, double b)
{
    assert(fabs(a-b) < 1e-10);
}

static void plane(void)
{
    double depth[81];
    zvoxelao_view v = {depth, 9, 9, 81, 1, 12, 4, 4};
    zvoxelao_result p;
    for (int i = 0; i < 81; ++i)
        depth[i] = 10;
    assert(zvoxelao_sample(&v, 4, 4, up, &p));
    assert(p.ao == 1);
    close_to(p.bent.x, 0);
    close_to(p.bent.y, 0);
    close_to(p.bent.z, 1);
    for (int i = 0; i < 81; ++i)
        depth[i] = 10 + 0.75*(i%9 - 4);
    assert(zvoxelao_sample(&v, 4, 4, (zvoxelao_vec){3,0,4}, &p));
    close_to(p.ao, 1);
    close_to(p.bent.x, 0.6);
    close_to(p.bent.y, 0);
    close_to(p.bent.z, 0.8);
    v.slices = 7;
    assert(zvoxelao_sample(&v, 4, 4, (zvoxelao_vec){3,0,4}, &p));
    close_to(p.ao, 1);
    close_to(p.bent.x, 0.6);
}

static zvoxelao_result wall(void)
{
    const double q = acos(-1)/4;
    close_to(zvoxelao_slice(-2*q, q, 0), 0.75);
    close_to(zvoxelao_slice(-q, q, 0), 0.5);
    close_to(zvoxelao_slice(-q, 2*q, q), (1+q/2)/sqrt(2));
    assert(isnan(zvoxelao_slice(0, NAN, 0)));
    double d[] = {3,3,2};
    zvoxelao_view v = {d, 3, 1, 3, 1, 4, 1, 1};
    zvoxelao_result p, faded;
    assert(zvoxelao_sample(&v, 1, 0, up, &p));
    close_to(p.ao, 0.75);
    assert(p.bent.x < 0);
    close_to(p.bent.y, 0);
    close_to(p.bent.x/p.bent.z, (sqrt(2)/4-1)/(2-sqrt(2)/4));
    v.radius = 2;
    assert(zvoxelao_sample(&v, 1, 0, up, &faded));
    assert(faded.ao > p.ao && faded.ao < 1);
    v.radius = 1.2;
    assert(zvoxelao_sample(&v, 1, 0, up, &faded));
    assert(faded.ao == 1);
    d[2] = 1000;
    v.radius = 4000;
    assert(zvoxelao_sample(&v, 1, 0, up, &faded));
    assert(faded.ao == 1);
    return p;
}

static void pit(void)
{
    double d[25];
    zvoxelao_view v = {d, 5, 5, 25, 1, 30000, 4, 2};
    for (int i = 0; i < 25; ++i)
        d[i] = 20000 - hypot(i%5-2, i/5-2);
    zvoxelao_result p;
    assert(zvoxelao_sample(&v, 2, 2, up, &p));
    close_to(p.ao, 0.5);
    close_to(p.bent.z, 1);
    for (int i = 0; i < 25; ++i)
        d[i] = 1;
    d[12] = 10001;
    v.slices = 2;
    assert(zvoxelao_sample(&v, 2, 2, up, &p));
    close_to(p.ao, 1.0/100000001);
    close_to(p.bent.z, 1);
}

static void colors(void)
{
    for (int i = 0; i <= 100; ++i) {
        double x = i/100.0;
        zvoxelao_vec b = gtao_multibounce(x, (zvoxelao_vec){0.9,0.1,0.5});
        assert(b.x >= x && b.y >= x && b.z >= x);
        if (i == 0 || i == 100)
            assert(b.x == x && b.y == x && b.z == x);
        if (i == 50) {
            assert(b.x > b.y);
            close_to(b.x, 0.8545125);
        }
    }
}

static void reject(zvoxelao_view v)
{
    zvoxelao_result p = {42, {1,2,3}};
    assert(!zvoxelao_sample(&v, 0, 0, up, &p));
    assert(p.ao == 42 && p.bent.z == 3);
}

static void guards(void)
{
    double d[4] = {1,1,1,1};
    zvoxelao_view v = {d, 2, 2, 4, 1, 4, 2, 1};
    zvoxelao_result p;
    assert(!zvoxelao_sample(NULL, 0, 0, up, &p));
    assert(!zvoxelao_sample(&v, 0, 0, up, NULL));
    assert(!zvoxelao_sample(&v, 2, 0, up, &p));
    assert(!zvoxelao_sample(&v, 0, 0, up, (void *)d));
    assert(!zvoxelao_sample(&v, 0, 0, up, (void *)&v));
    assert(!zvoxelao_sample(&v, 0, 0, (zvoxelao_vec){NAN,0,1}, &p));
    d[0] = 0;
    reject(v);
    d[0] = -1;
    reject(v);
    d[0] = 1;
    d[1] = NAN;
    reject(v);
    d[1] = 1;
    v.radius = 0;
    reject(v);
    v.radius = NAN;
    reject(v);
    v.radius = 4;
    v.slices = 0;
    reject(v);
    v.slices = 2;
    v.steps = 0;
    reject(v);
    v.steps = 1;
    v.capacity = 3;
    reject(v);
    v.capacity = SIZE_MAX;
    reject(v);
    v.capacity = 4;
    v.width = SIZE_MAX/2+1;
    reject(v);
    v.width = 2;
    v.depth = NULL;
    reject(v);
}

int main(void)
{
    plane();
    pit();
    colors();
    guards();
    zvoxelao_result p = wall();
    uint64_t digest = zvoxelao_digest(p);
    assert(digest == UINT64_C(0xf324d9a151a131fe));
    assert(digest == zvoxelao_digest(wall()));
    p.bent.x = -p.bent.x;
    assert(digest != zvoxelao_digest(p));
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
