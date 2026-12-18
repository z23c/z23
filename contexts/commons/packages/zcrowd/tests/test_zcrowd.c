/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zcrowd/zcrowd.h"

#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

static const struct zcr_cfg cfg = {12, 2, 0, 0, 0};

static void formations(void)
{
    float xy[38];
    for (int form = 0; form < 4; ++form) {
        assert(zcr_compute_formation(form, 19, 4, -2, 0.7f, 2, xy));
        for (int i = 0; i < 19; ++i)
            for (int j = 0; j < i; ++j)
                assert(hypot(xy[2*i] - xy[2*j], xy[2*i+1] - xy[2*j+1]) >= 1.98);
    }
    assert(!zcr_compute_formation(4, 19, 0, 0, 0, 1, xy));
    for (int i = 0; i < 38; ++i)
        assert(xy[i] == 0);
    assert(!zcr_compute_formation(ZCR_FORM_GRID, 2, NAN, 0, 0, 1, xy));
    assert(!zcr_compute_formation(ZCR_FORM_LINE, 2, 0, FLT_MAX, 0, 1, xy));
    assert(!zcr_compute_formation(ZCR_FORM_RING, 2, 0, 0, 0, 0, xy));
    assert(zcr_compute_formation(ZCR_FORM_RING, 1, 3, 4, 0, 1, xy));
    assert(xy[0] == 3 && xy[1] == 4);
}

static void flow(void)
{
    float grid[] = {1, 0, 0, 2, -1, 0, 0, 4}, d[2];
    struct zcr_flow_field f = {2, 2, 2, -1, 3, grid};
    assert(zcr_sample_flow(&f, 0, 3.5f, d));
    assert(fabs(d[0] - 1 / sqrt(26)) < 1e-6);
    assert(fabs(d[1] - 5 / sqrt(26)) < 1e-6);
    assert(zcr_sample_flow(&f, -100, 100, d) && d[0] == -1 && d[1] == 0);
    assert(zcr_sample_flow(&f, 100, -100, d) && d[0] == 0 && d[1] == 1);
    assert(!zcr_sample_flow(&f, -1, 4, d) && d[0] == 0 && d[1] == 0);
    assert(!zcr_sample_flow(&f, NAN, 0, d));
    grid[0] = NAN;
    assert(!zcr_sample_flow(&f, -1, 3, d));
    f.width = f.height = UINT32_MAX;
    assert(!zcr_sample_flow(&f, 0, 0, d));
    f.cell_size = 0;
    assert(!zcr_sample_flow(&f, 0, 0, d));
}

static void check(const struct zcr_agent *a, unsigned n)
{
    for (unsigned i = 0; i < n; ++i) {
        assert(hypot(a[i].vx, a[i].vy) <= a[i].max_speed);
        for (unsigned j = 0; j < i; ++j)
            assert(hypot((double)a[i].x - a[j].x, (double)a[i].y - a[j].y)
                   >= (double)a[i].radius + a[j].radius);
    }
}

static void swap_goals(unsigned n)
{
    struct zcr_agent a[16] = {0}, s[16];
    float xy[32];
    assert(zcr_compute_formation(ZCR_FORM_RING, n, 0, 0, 0, n == 2 ? 10 : 2, xy));
    for (unsigned i = 0; i < n; ++i) {
        a[i].x = xy[2*i];
        a[i].y = xy[2*i+1];
        a[i].radius = 0.3f;
        a[i].max_speed = 2;
    }
    double lateral = 0;
    for (unsigned tick = 0; tick < 400; ++tick) {
        for (unsigned i = 0; i < n; ++i) {
            a[i].pref_vx = -xy[2*i] - a[i].x;
            a[i].pref_vy = -xy[2*i+1] - a[i].y;
        }
        assert(zcr_step_crowd(a, n, &cfg, 0.05f, s));
        check(a, n);
        assert(memcmp(a, s, n * sizeof(*a)) == 0);
        lateral = fmax(lateral, fabs(a[0].y));
    }
    assert(lateral > 0.29);
    for (unsigned i = 0; i < n; ++i)
        assert(hypot(a[i].x + xy[2*i], a[i].y + xy[2*i+1]) < 0.001);
    uint64_t expected = n == 2 ? UINT64_C(0xeda7575499c94110) : UINT64_C(0xbe176ed8ecd77d2d);
    assert(zcr_crowd_digest(a, n) == expected);
    printf("%u agents %016" PRIx64 "\n", n, zcr_crowd_digest(a, n));
}

static void rejection(void)
{
    struct zcr_agent a[3] = {{.radius = 1}, {.radius = 1}, {.radius = 1}};
    struct zcr_agent s[2], original[3], zero[2] = {0};
    memcpy(original, a, sizeof(a));
    assert(!zcr_step_crowd(a, 2, &cfg, 1, a));
    assert(!zcr_step_crowd(a, 2, &cfg, 1, a+1));
    assert(!zcr_step_crowd(a+1, 2, &cfg, 1, a));
    assert(memcmp(original, a, sizeof(a)) == 0);
    assert(zcr_step_crowd(a, 2, &cfg, 1, s));
    check(a, 2);
    assert(a[0].x == -a[1].x);
    assert(!zcr_step_crowd(a, 2, &cfg, NAN, s));
    assert(memcmp(s, zero, sizeof(s)) == 0);
    struct zcr_cfg bad = cfg;
    bad.align_weight = INFINITY;
    assert(!zcr_step_crowd(a, 2, &bad, 1, s));
    a[1].vx = NAN;
    memcpy(original, a, sizeof(a));
    assert(!zcr_step_crowd(a, 2, &cfg, 1, s));
    assert(memcmp(original, a, sizeof(a)) == 0);
    assert(zcr_crowd_digest(a, 2) == 0 && zcr_crowd_digest(NULL, 1) == 0);
}

static void flock(void)
{
    struct zcr_agent a[2] = {{.radius = 0.2f, .max_speed = 10},
                             {.x = 2, .vy = 1, .radius = 0.2f, .max_speed = 10}};
    struct zcr_agent s[2];
    struct zcr_cfg c = {4, 1, 1, 2, 1};
    assert(zcr_step_crowd(a, 2, &c, 0.1f, s));
    assert(a[0].vx == 1.5f && a[0].vy == 2);
    a[1].group_id = 1;
    assert(zcr_step_crowd(a, 2, &c, 0.1f, s));
    assert(a[0].vx < 0 && a[0].vy > 0);
    a[0].x = -5;
    a[1].x = 5;
    a[0].y = a[1].y = 0;
    a[0].pref_vx = 10;
    a[1].pref_vx = -10;
    assert(zcr_step_crowd(a, 2, &c, 1, s));
    assert(a[0].x < a[1].x);
    check(a, 2);
}

int main(void)
{
    formations();
    flow();
    rejection();
    flock();
    swap_goals(2);
    swap_goals(16);
    return 0;
}
