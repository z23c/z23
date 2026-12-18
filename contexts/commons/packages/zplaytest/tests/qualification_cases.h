/* SPDX-License-Identifier: Apache-2.0 */
#include <math.h>

static const struct zpt_action route[] = {
    {.op = ZPT_MOVE_TO, .ticks = 3, .target.x = 2},
    {.op = ZPT_MOVE_TO, .ticks = 3, .target.x = 4},
    {.op = ZPT_MOVE_TO, .ticks = 3, .target.x = 6},
    {.op = ZPT_WAIT, .ticks = 1},
    {.op = ZPT_PRESS_BUTTON, .ticks = 1, .button = 4},
    {.op = ZPT_VERIFY_IN_ZONE, .target.x = 6},
    {.op = ZPT_VERIFY_SCORE_GE, .score = 1}
};
static const struct zpt_limits bounds = {12, 3, -5, 100, 5};

enum fault { HEALTHY, WALL, SPIKE, ENERGY, FALL, BAD_POS, BAD_TIME, NO_PRESS, DRIFT };
struct avatar {
    enum fault fault;
    float x;
    int64_t score;
};

static bool simulate(void *world, uint32_t tick, const struct zpt_action *a,
                     struct zpt_sample *s)
{
    struct avatar *w = world;
    if (a->op == ZPT_MOVE_TO && w->fault != WALL) {
        ++w->x;
        s->velocity.x = 1;
    }
    if (a->op == ZPT_PRESS_BUTTON && a->button == 4 && w->fault != NO_PRESS)
        ++w->score;
    s->score = w->score;
    s->position.x = w->x;
    s->frame_ms = 16;
    s->mass_kg = 2;
    s->gravity = 10;
    if (tick == 4) {
        switch (w->fault) {
        case SPIKE: s->velocity.z = 6; break;
        case ENERGY: s->position.y = 5; break;
        case FALL: s->position.y = -6; break;
        case BAD_POS: s->position.z = NAN; break;
        case BAD_TIME: s->frame_ms = INFINITY; break;
        default: break;
        }
    }
    if (tick == 8 && w->fault == DRIFT)
        s->position.z = 1;
    return true;
}

static struct zpt_run replay(enum fault fault, struct zpt_sample *trace, uint32_t limit)
{
    struct avatar w = {.fault = fault};
    struct zpt_limits l = bounds;
    l.max_ticks = limit;
    struct zpt_run r;
    uint32_t flags = zpt_run_scenario(route, sizeof route / sizeof route[0],
                                      (struct zpt_vec){0}, &l, simulate, &w, trace, 12, &r);
    CHECK(flags == r.failures);
    return r;
}

static void test_watchdog(void)
{
    struct zpt_sample trace[12];
    struct zpt_run r = replay(WALL, trace, 12);
    CHECK(r.failures == ZPT_FAIL_STUCK && r.fail_tick == 2 && r.ticks == 3);
    r = replay(SPIKE, trace, 12);
    CHECK(r.failures == ZPT_FAIL_PHYSICS_BLOWUP && r.fail_tick == 4 && r.peak_speed > 6);
    r = replay(ENERGY, trace, 12);
    CHECK(r.failures == ZPT_FAIL_PHYSICS_BLOWUP && r.fail_tick == 4 && r.peak_energy == 101);
    r = replay(BAD_POS, trace, 12);
    CHECK(r.failures == ZPT_FAIL_NONFINITE && r.fail_tick == 4);
    r = replay(BAD_TIME, trace, 12);
    CHECK(r.failures == ZPT_FAIL_NONFINITE && r.fail_tick == 4);
    r = replay(FALL, trace, 12);
    CHECK(r.failures == ZPT_FAIL_FALL && r.fail_tick == 4);
    r = replay(HEALTHY, trace, 5);
    CHECK(r.failures == ZPT_FAIL_TIMEOUT && r.fail_tick == 4);
    r = replay(NO_PRESS, trace, 12);
    CHECK(r.failures == ZPT_FAIL_SCORE && r.fail_tick == 9);
    r = replay(DRIFT, trace, 12);
    CHECK(r.failures == ZPT_FAIL_ZONE && r.fail_tick == 8);
    r = replay(HEALTHY, trace, 13);
    CHECK(r.failures == ZPT_FAIL_INVALID && !r.ticks);
}

static void test_budget(void)
{
    struct zpt_sample trace[100] = {0};
    float scratch[100];
    struct zpt_stats stats;
    struct zpt_profile p = zpt_60fps;
    for (unsigned i = 0; i < 100; ++i)
        trace[i].frame_ms = 16.667f;
    CHECK(zpt_budget(trace, 100, &p, scratch, 100, &stats) == ZPT_PASS);
    CHECK(stats.p99_ms == 16.667f && !stats.hitch_count);
    trace[0].frame_ms = trace[57].frame_ms = trace[99].frame_ms = 45;
    CHECK(zpt_budget(trace, 100, &p, scratch, 100, &stats) ==
          (ZPT_FAIL_P99 | ZPT_FAIL_MAX_FRAME | ZPT_FAIL_HITCH_BUDGET));
    CHECK(stats.hitch_count == 3 && stats.max_ms == 45 && stats.p99_ms == 45);
    CHECK(stats.p50_ms == 16.667f && stats.p95_ms == 16.667f);
    for (unsigned i = 0; i < 100; ++i)
        trace[i].frame_ms = (float)(100 - i);
    trace[2].ram_bytes = UINT64_MAX;
    trace[8].vram_bytes = 60;
    p = zpt_120fps;
    p.max_ram_bytes = UINT64_MAX - 1;
    p.max_vram_bytes = 59;
    p.hitch_threshold_ms = 90;
    p.max_hitches = 10;
    CHECK(zpt_budget(trace, 100, &p, scratch, 100, &stats) ==
          (ZPT_FAIL_P50 | ZPT_FAIL_P95 | ZPT_FAIL_P99 | ZPT_FAIL_MAX_FRAME |
           ZPT_FAIL_RAM | ZPT_FAIL_VRAM));
    CHECK(stats.p50_ms == 50 && stats.p95_ms == 95 && stats.p99_ms == 99);
    CHECK(stats.peak_ram_bytes == UINT64_MAX && stats.peak_vram_bytes == 60);
    CHECK(stats.hitch_count == 10);
    CHECK(zpt_budget(trace, 100, &p, scratch, 99, &stats) == ZPT_FAIL_INVALID);
    trace[1].frame_ms = NAN;
    CHECK(zpt_budget(trace, 100, &p, scratch, 100, &stats) == ZPT_FAIL_NONFINITE);
}

static void test_qualification(void)
{
    test_watchdog();
    test_budget();
    struct zpt_sample a[12], b[12];
    struct zpt_run first = replay(HEALTHY, a, 12), second = replay(HEALTHY, b, 12);
    CHECK(first.failures == ZPT_PASS && first.completed == 7 && first.ticks == 10);
    CHECK(a[1].position.x == 2 && a[3].position.x == 4 && a[5].position.x == 6);
    CHECK(first.digest == UINT64_C(0xc2149e1cea3a3370) && second.digest == first.digest);
    struct zpt_revision g = {a, first.ticks, 16, first.digest};
    struct zpt_revision c = {b, second.ticks, 16, second.digest};
    struct zpt_tolerance t = {5, 0.5f, true};
    CHECK(zpt_compare(&g, &c, &t) == ZPT_PASS);
    c.p99_ms = 20;
    CHECK(zpt_compare(&g, &c, &t) == ZPT_FAIL_REGRESSION);
    t.max_p99_regression_pct = 25;
    b[3].position.z = 0.5f;
    CHECK(zpt_compare(&g, &c, &t) == ZPT_PASS);
    c.digest ^= 1;
    b[3].position.z = 1;
    CHECK(zpt_compare(&g, &c, &t) == (ZPT_FAIL_TRAJECTORY | ZPT_FAIL_DIGEST));
    t.require_exact_digest = false;
    CHECK(zpt_compare(&g, &c, &t) == ZPT_FAIL_TRAJECTORY);
    b[3].position.z = NAN;
    CHECK(zpt_compare(&g, &c, &t) == ZPT_FAIL_NONFINITE);
}
