/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: zvehicle CLI. `zvehicle selftest` runs the qualification checks. */

#include "zvehicle/zvehicle.h"

#include <math.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

static int g_fail;

static void expect(int cond, const char *name)
{
    if (cond)
        return;
    fprintf(stderr, "fail %s\n", name);
    g_fail++;
}

static void self_char(void)
{
    struct zchar_state st;
    struct zchar_state saved;
    struct zchar_cfg cfg;
    struct zchar_input in;
    double up[3] = {0.0, 1.0, 0.0};
    memset(&cfg, 0, sizeof cfg);
    cfg.slope_limit_cos = 0.5;
    cfg.max_speed = 8.0;
    cfg.accel = 40.0;
    cfg.air_accel = 12.0;
    cfg.gravity = 20.0;
    cfg.jump_speed = 7.0;
    cfg.coyote_time = 0.2;
    cfg.jump_buffer_time = 0.25;
    memset(&st, 0, sizeof st);
    memset(&in, 0, sizeof in);
    expect(zchar_step(&st, &cfg, &in, 0.0, up, 0.05), "ground");
    expect(zchar_step(&st, &cfg, &in, -10.0, up, 0.05), "leave");
    in.jump = 1;
    expect(zchar_step(&st, &cfg, &in, -10.0, up, 0.05), "jump");
    expect(st.vel[1] == cfg.jump_speed, "coyote");
    saved = st;
    expect(!zchar_step(&st, &cfg, &in, 0.0, up, 0.0), "dt");
    expect(memcmp(&st, &saved, sizeof st) == 0, "untouched");
}

static void self_vehicles(void)
{
    struct zveh_car car;
    struct zveh_car_cfg cc;
    struct zveh_car_input cin;
    struct zveh_aircraft craft;
    struct zveh_aircraft_cfg ac;
    struct zveh_aircraft_input ain;
    int i;
    memset(&cc, 0, sizeof cc);
    cc.mass = 1000.0;
    cc.wheelbase = 2.5;
    cc.track = 1.5;
    cc.max_steer = 0.45;
    cc.steer_ref = 20.0;
    cc.engine_force = 5000.0;
    cc.brake_force = 20000.0;
    cc.cornering = 8000.0;
    cc.max_speed = 60.0;
    cc.spring = 20000.0;
    cc.damper = 4000.0;
    cc.gravity = 10.0;
    cc.travel = 0.5;
    memset(&car, 0, sizeof car);
    memset(&cin, 0, sizeof cin);
    cin.throttle = 1.0;
    for (i = 0; i < 60; i++)
        expect(zveh_car_step(&car, &cc, &cin, 1.0 / 60.0), "car");
    expect(car.vel[0] > 4.0, "speed");

    memset(&ac, 0, sizeof ac);
    ac.mass = 1000.0;
    ac.wing_area = 16.0;
    ac.lift_slope = 4.0;
    ac.drag_coeff = 0.0396879;
    ac.stall_speed = 40.0;
    ac.stall_aoa = 0.45;
    ac.stall_scale = 0.25;
    ac.rho = 1.0;
    ac.thrust_max = 800.0;
    ac.gravity = 10.0;
    ac.pitch_gain = 1.5;
    ac.roll_gain = 1.5;
    ac.yaw_gain = 0.8;
    ac.ang_damp = 2.0;
    ac.max_speed = 120.0;
    memset(&craft, 0, sizeof craft);
    memset(&ain, 0, sizeof ain);
    craft.vel[0] = 50.0;
    craft.pitch = 0.125;
    ain.throttle = 1.0;
    for (i = 0; i < 30; i++)
        expect(zveh_aircraft_step(&craft, &ac, &ain, 1.0 / 60.0), "air");
    expect(fabs(craft.vel[1]) < 1.0, "level");
}

static void self_econ_replay(void)
{
    struct zecon_ledger book;
    struct zecon_pool pool;
    struct zreplay_input inputs[4];
    struct zreplay_checkpoint checks[4];
    struct zreplay_stream stream;
    struct zreplay_input frame;
    uint64_t digest;
    uint32_t index = 0;
    int64_t cost = 0;
    memset(&pool, 0, sizeof pool);
    pool.mode = ZECON_LINEAR;
    pool.linear_price = 2;
    pool.reserve_out = 10;
    pool.reserve_in = 0;
    expect(zecon_init(&book, 1, 2), "book");
    expect(zecon_set(&book, 0, 0, 20), "gold");
    expect(zecon_quote_buy(&pool, 3, &cost) && cost == 6, "quote");
    expect(zecon_execute_trade(&book, &pool, 0, 0, 1, 3), "trade");
    expect(book.bal[0][0] + pool.reserve_in == 20, "conserve");
    expect(zreplay_init(&stream, inputs, 4, checks, 4), "init");
    memset(&frame, 0, sizeof frame);
    frame.tick = 1;
    frame.data[0] = 9;
    expect(zreplay_record(&stream, &frame, 1, 0xabcull), "rec");
    digest = zreplay_digest(&stream);
    expect(zreplay_verify_digest(&stream, digest), "digest");
    expect(zreplay_seek_tick(&stream, 1, &index) && index == 0, "seek");
}

static void self_bench(void)
{
    static struct zveh_car cars[1000];
    struct zveh_car_cfg cfg;
    struct zveh_car_input in;
    clock_t t0;
    clock_t t1;
    long ms;
    int i;
    int k;
    memset(&cfg, 0, sizeof cfg);
    cfg.mass = 1000.0;
    cfg.wheelbase = 2.5;
    cfg.track = 1.5;
    cfg.max_steer = 0.4;
    cfg.steer_ref = 20.0;
    cfg.engine_force = 4000.0;
    cfg.brake_force = 8000.0;
    cfg.cornering = 5000.0;
    cfg.max_speed = 50.0;
    cfg.spring = 20000.0;
    cfg.damper = 3000.0;
    cfg.gravity = 10.0;
    cfg.travel = 0.4;
    memset(cars, 0, sizeof cars);
    memset(&in, 0, sizeof in);
    in.throttle = 0.8;
    in.steer = 0.1;
    t0 = clock();
    for (k = 0; k < 600; k++) {
        for (i = 0; i < 1000; i++) {
            if (!zveh_car_step(&cars[i], &cfg, &in, 1.0 / 60.0))
                g_fail++;
        }
    }
    t1 = clock();
    ms = (long)((t1 - t0) * 1000 / CLOCKS_PER_SEC);
    printf("benchmark_ms %ld\n", ms);
    expect(isfinite(cars[10].vel[0]), "finite");
}

static int selftest(void)
{
    self_char();
    self_vehicles();
    self_econ_replay();
    self_bench();
    if (g_fail) {
        fprintf(stderr, "zvehicle selftest failed %d\n", g_fail);
        return 1;
    }
    printf("zvehicle selftest ok\n");
    return 0;
}

int main(int argc, char **argv)
{
    if (argc == 2 && strcmp(argv[1], "selftest") == 0)
        return selftest();
    fprintf(stderr, "usage: zvehicle selftest\n");
    return 2;
}
