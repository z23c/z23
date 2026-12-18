// SPDX-License-Identifier: Apache-2.0
#include "zgpuplat/zgpuplat.h"
#include <assert.h>
#include <math.h>
#include <stdio.h>

// Near 1 and far 9. Clip depth is (z + 9) / 8.
static const zgpl_matrix camera = {{{1,0,0,0},{0,1,0,0},{0,0,.125,1.125},{0,0,-1,0}}};

static void check_frustum(zgpl_api api)
{
    zgpl_matrix m;
    assert(zgpl_adapt(api, &camera, &m));
    assert(m.m[1][1] == (api == ZGPL_API_YDOWN_Z01 ? -1 : 1));
    assert(m.m[2][3] == (api == ZGPL_API_CPU_REF ? 2.25 : 1.125));
    double previous = 2;
    for (int d = 1; d <= 9; ++d) {
        zgpl_point out;
        for (int i = -3; i <= 3; ++i)
            for (int j = -3; j <= 3; ++j) {
                zgpl_point v = {i*d/3., j*d/3., -d};
                assert(zgpl_project(api, &m, &v, 1920, 1080, &out));
                assert(fabs(out.x - (3+i)*320) < 1e-6);
                assert(fabs(out.y - (3-j)*180) < 1e-6);
                assert(fabs(out.z - (9-d)/(8.*d)) < 1e-12);
                assert(out.z < previous);
            }
        previous = out.z;
    }
}

static void bad_projection(void)
{
    zgpl_matrix m = camera;
    zgpl_point v = {0,0,-1}, out = {7,8,9};
    assert(!zgpl_adapt(0, &m, &m));
    assert(!zgpl_adapt(ZGPL_API_COUNT, &camera, &m));
    assert(!zgpl_project(0, &m, &v, 1, 1, &v));
    assert(!zgpl_project(0, &m, &v, 0, 1, &out));
    assert(!zgpl_project(0, &m, &v, 1, 0, &out));
    v.z = 0;
    assert(!zgpl_project(0, &m, &v, 1, 1, &out));
    v.z = INFINITY;
    assert(!zgpl_project(0, &m, &v, 1, 1, &out));
    m.m[1][0] = NAN;
    zgpl_matrix copy;
    assert(!zgpl_adapt(0, &m, &copy));
    assert(out.x == 7);
}

static void commands(void)
{
    zgpl_stream s = {};
    assert(!zgpl_encode(&s, (zgpl_command){ZGPL_BEGIN,5,0}));
    assert(zgpl_encode(&s, (zgpl_command){ZGPL_BEGIN,4,0}));
    assert(!zgpl_encode(&s, (zgpl_command){ZGPL_DRAW,3,0}));
    assert(!zgpl_encode(&s, (zgpl_command){ZGPL_END,0,0}));
    for (unsigned n = 1; n < 256; ++n)
        assert(!zgpl_encode(&s, (zgpl_command){ZGPL_BIND,0,n}));
    assert(!zgpl_encode(&s, (zgpl_command){ZGPL_BIND,16,0}));
    assert(zgpl_encode(&s, (zgpl_command){ZGPL_BIND,15,256}));
    assert(!zgpl_encode(&s, (zgpl_command){ZGPL_PUSH,129,0}));
    assert(!zgpl_encode(&s, (zgpl_command){ZGPL_PUSH,132,0}));
    assert(!zgpl_encode(&s, (zgpl_command){ZGPL_PUSH,127,0}));
    assert(zgpl_encode(&s, (zgpl_command){ZGPL_PUSH,128,0}));
    assert(zgpl_encode(&s, (zgpl_command){ZGPL_DRAW,3,0}));
    assert(!zgpl_validate(&s));
    assert(zgpl_encode(&s, (zgpl_command){ZGPL_END,0,0}));
    assert(!zgpl_encode(&s, (zgpl_command){ZGPL_END,0,0}));
    zgpl_queue q = {};
    assert(zgpl_submit(&q, &s));
    assert(zgpl_submit(&q, &s));
    assert(!zgpl_submit(&q, &s));
    q.completed = 1;
    assert(zgpl_submit(&q, &s));
    q.completed = 3;
    s.commands[1].offset++;
    assert(!zgpl_submit(&q, &s));
    assert(q.submitted == 3);
    s.count = ZGPL_CAPACITY + 1;
    assert(!zgpl_validate(&s));
}

static void spike(double budget)
{
    zgpl_quality q = zgpl_full();
    assert(zgpl_step(&q, budget*.96, budget, 0));
    int last = -3, misses = 0, recovered = 0;
    for (int i = 0; i < 160; ++i) {
        unsigned before = q.percent;
        double scale = before / 100.;
        double ms = budget * (i < 120 ? 2 : .96) * scale * scale;
        if (i < 120 && ms >= budget)
            ++misses;
        else if (!recovered)
            recovered = i + 1;
        assert(zgpl_step(&q, ms, budget, .3));
        if (q.percent != before) {
            assert(i - last >= 3);
            last = i;
        }
        if (i >= 120)
            assert(q.percent >= before);
        if (i >= 8 && i < 120)
            assert(ms < budget);
    }
    assert(recovered > 0 && recovered <= 8);
    assert(misses < 6); // Fewer than 5% of 120 samples at or above budget.
    assert(q.percent == 100);
    printf("%.2f ms recovered frame %d, misses %d/120\n", budget, recovered, misses);
}

// Uniform +-5% jitter around 0.98x and 0.99x budget at full scale.
static void noisy(double budget)
{
    unsigned worst = 0;
    for (uint32_t seed = 1; seed <= 4000; ++seed) {
        zgpl_quality q = zgpl_full();
        uint32_t r = seed * UINT32_C(2654435761);
        double load = seed % 2 ? .98 : .99;
        unsigned changes = 0;
        for (int i = 0; i < 120; ++i) {
            r = r * UINT32_C(1664525) + UINT32_C(1013904223);
            double jitter = .95 + .1 * (r >> 16) / 65535.;
            unsigned before = q.percent;
            double scale = before / 100.;
            assert(zgpl_step(&q, budget * load * jitter * scale * scale, budget, 0));
            changes += q.percent != before;
        }
        if (changes > worst)
            worst = changes;
    }
    printf("%.2f ms noisy 0.98x-0.99x worst transitions %u/120\n", budget, worst);
    assert(worst <= 2);
}

static void thermal(void)
{
    zgpl_quality q = zgpl_full();
    assert(zgpl_digest(&q) == UINT64_C(0x0200000064000000));
    assert(!zgpl_step(&q, NAN, 16, 0));
    assert(!zgpl_step(&q, 1, INFINITY, 0));
    assert(!zgpl_step(&q, 1, 0, 0));
    assert(!zgpl_step(&q, 1, 16, NAN));
    assert(!zgpl_step(&q, 1, 16, 1.1));
    assert(zgpl_step(&q, 32, 16, .85));
    assert(!q.hot && q.percent == 80);
    assert(zgpl_step(&q, 1, 16, .86));
    assert(zgpl_digest(&q) == UINT64_C(0x02002A0041000201));
    for (int i = 0; i < 30; ++i) {
        assert(zgpl_step(&q, 1, 16, .7));
        assert(q.hot && q.percent == 65 && q.shadow == 1 && q.volumetric == 1);
    }
    assert(zgpl_step(&q, 1, 16, .69));
    assert(!q.hot && q.percent == 70);
    for (int i = 0; i < 30; ++i)
        assert(zgpl_step(&q, 100, 16, 1));
    assert(q.percent == 50 && q.lod_bias == 3);
    q.percent = 49;
    assert(!zgpl_digest(&q));
    assert(!zgpl_step(&q, 1, 16, 0));
}

int main(void)
{
    for (unsigned api = 0; api < ZGPL_API_COUNT; ++api)
        check_frustum(api);
    bad_projection();
    commands();
    spike(16.67);
    spike(8.33);
    noisy(16.67);
    noisy(8.33);
    thermal();
    assert(zgpl_qualify());
    puts("PASS");
}
