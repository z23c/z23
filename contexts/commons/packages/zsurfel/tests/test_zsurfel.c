/* SPDX-License-Identifier: Apache-2.0 */
#include "zsurfel/zsurfel.h"
#include <assert.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

static const zsr_vec up = {{0,0,1}}, down = {{0,0,-1}}, zero = {0};
static const zsr_vec red = {{100,0,0}};

static zsr_disk patch(double x, double z, zsr_vec normal)
{
    return (zsr_disk){.pos = {{x,0,z}}, .unit_normal = normal,
                      .radius = 0.5, .albedo = {{1,1,1}}};
}

static void analytical(void)
{
    assert(zsr_reference());
    const double pi = 3.14159265358979323846;
    for (int i = 1; i <= 100; ++i) {
        double d = i * 0.1;
        zsr_disk emitter = patch(0, d, down);
        double area = pi * 0.25;
        double f = zsr_form_factor(zero, up, emitter);
        assert(fabs(f - area / (pi * d * d + area)) < 1e-10);
        assert(zsr_form_factor(zero, down, emitter) == 0);
    }
    assert(zsr_form_factor(zero, up, patch(0, 0, down)) == 0);
    assert(zsr_form_factor(zero, up, patch(0, 1e-14, down)) == 0);
    assert(fabs(zsr_form_factor(zero, up, patch(1, 1, down)) - 1.0/18) < 1e-12);
}

static bool divider(zsr_vec a, zsr_vec b, void *ctx)
{
    double x = *(double *)ctx;
    return (a.v[0] < x) != (b.v[0] < x);
}

static uint64_t dynamic(void)
{
    zsr_grid g;
    zsr_surfel slots[3];
    uint32_t heads[7];
    assert(zsr_init(&g, slots, 3, heads, 7, 1));
    zsr_disk a = patch(-1, 1, (zsr_vec){{1,0,0}});
    zsr_disk b = patch(3, 1, (zsr_vec){{-1,0,0}});
    a.direct_radiance = red;
    assert(zsr_place(&g, patch(0, 0, up), 0, 0.5) == 0);
    assert(zsr_place(&g, a, 0, 0.5) == 1);
    assert(zsr_place(&g, b, 0, 0.5) == 2);
    assert(zsr_gather(&g, 0.01, NULL, NULL));
    zsr_vec result;
    assert(zsr_query(&g, zero, up, &result));
    assert(fabs(result.v[0] - 100.0/18) < 1e-12);
    assert(zsr_set_direct(&g, 1, (zsr_vec){{101,0,0}}));
    assert(zsr_gather(&g, 0.01, NULL, NULL));
    assert(fabs(slots[0].indirect_irradiance.v[0] - 100.01/18) < 1e-12);
    assert(slots[0].variance.v[0] > 0 && slots[0].weight_sum > 1);
    assert(zsr_set_direct(&g, 1, zero) && zsr_set_direct(&g, 2, red));
    assert(zsr_gather(&g, 0.01, NULL, NULL));
    assert(zsr_query(&g, zero, up, &result));
    assert(fabs(result.v[0] - 30.0/41) < 1e-12 && slots[0].weight_sum == 1);
    assert(result.v[1] == 0 && result.v[2] == 0);
    assert(zsr_query(&g, zero, down, &result) && result.v[0] == 0);
    double wall = 1;
    assert(zsr_gather(&g, 0.01, divider, &wall));
    assert(zsr_query(&g, zero, up, &result) && result.v[0] == 0);
    assert(zsr_gather(&g, 0.01, NULL, NULL));
    assert(fabs(slots[0].indirect_irradiance.v[0] - 30.0/41) < 1e-12);
    return zsr_digest(&g);
}

static void spatial(uint32_t buckets)
{
    zsr_grid g;
    zsr_surfel slots[3];
    uint32_t heads[31];
    assert(zsr_init(&g, slots, 3, heads, buckets, 2));
    zsr_disk a = patch(-0.5, 0, up), b = patch(0.5, 0, up);
    for (int i = 0; i < 1000; ++i)
        assert(zsr_place(&g, a, 0, 1) == 0);
    assert(zsr_place(&g, patch(-0.1, 0, up), 0, 1) == 0);
    assert(g.count == 1 && zsr_place(&g, b, 0, 1) == 1);
    double c;
    assert(zsr_coverage(&g, zero, up, &c) && c == 0.5625);
    zsr_disk light = patch(-0.5, 1, down);
    light.direct_radiance = red;
    assert(zsr_place(&g, light, 2, 1) == 2 && slots[2].disk.radius == 1);
    assert(zsr_gather(&g, 1, NULL, NULL));
    zsr_vec q;
    assert(zsr_query(&g, zero, up, &q));
    assert(fabs(q.v[0] - (50 + 100.0/6) / 2) < 1e-12);
    assert(zsr_place(&g, a, 0, 1) == 0);
    assert(zsr_place(&g, patch(9, 0, up), 0, 1) == 1);
    assert(zsr_coverage(&g, b.pos, up, &c) && c == 0);
    assert(zsr_invalidate_aabb(&g, light.pos, light.pos));
    assert(!slots[2].active && g.count == 2 && slots[0].indirect_irradiance.v[0] == 50);
    assert(zsr_gather(&g, 0.1, NULL, NULL) && slots[0].indirect_irradiance.v[0] == 0);
    assert(zsr_place(&g, light, 2, 1) == 2);
}

static void invalid(void)
{
    zsr_grid g;
    zsr_surfel s[2];
    uint32_t h[2];
    assert(!zsr_init(&g, s, 2, (uint32_t *)&s[1], 2, 1));
    assert(!zsr_init(&g, s, 2, h, 2, NAN));
    assert(zsr_init(&g, s, 2, h, 2, 1));
    zsr_disk d = patch(0, 0, up);
    assert(zsr_place(&g, d, 0, 1) == 0);
    uint64_t before = zsr_digest(&g);
    const double bad[] = {NAN, INFINITY, -INFINITY};
    for (int i = 0; i < 3; ++i) {
        zsr_vec v = {{bad[i],0,0}};
        d.pos = v;
        assert(zsr_place(&g, d, 0, 1) == UINT32_MAX);
        d.pos = zero;
        d.unit_normal = v;
        assert(zsr_place(&g, d, 0, 1) == UINT32_MAX);
        d.unit_normal = up;
        d.direct_radiance = v;
        assert(zsr_place(&g, d, 0, 1) == UINT32_MAX);
        assert(!zsr_set_direct(&g, 0, v));
        d.direct_radiance = zero;
    }
    d.radius = 0;
    assert(zsr_place(&g, d, 0, 1) == UINT32_MAX && zsr_form_factor(zero, up, d) < 0);
    assert(!zsr_query(&g, zero, up, &s[0].indirect_irradiance));
    assert(!zsr_coverage(&g, zero, up, &g.cell_size));
    assert(!zsr_gather(&g, 0.1, divider, s));
    assert(!zsr_gather(&g, NAN, NULL, NULL));
    assert(!zsr_invalidate_aabb(&g, up, down));
    assert(before == zsr_digest(&g));
}

int main(void)
{
    analytical();
    spatial(1);
    spatial(31);
    invalid();
    uint64_t digest = dynamic();
    assert(digest == UINT64_C(0x7df7d422a97232fc));
    assert(digest == dynamic());
    printf("zsurfel passed %016" PRIx64 "\n", digest);
    return 0;
}
