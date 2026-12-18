/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: zvehicle kinematics, economy conservation, replay, benchmark. */

#include "zvehicle/zvehicle.h"

#include <float.h>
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

static struct zchar_cfg char_cfg(void)
{
    struct zchar_cfg c;
    memset(&c, 0, sizeof c);
    c.slope_limit_cos = 0.5;
    c.max_speed = 8.0;
    c.accel = 40.0;
    c.air_accel = 12.0;
    c.gravity = 20.0;
    c.jump_speed = 7.0;
    c.coyote_time = 0.2;
    c.jump_buffer_time = 0.25;
    return c;
}

static void test_coyote(void)
{
    struct zchar_state st;
    struct zchar_cfg cfg = char_cfg();
    struct zchar_input in;
    double up[3] = {0.0, 1.0, 0.0};
    memset(&st, 0, sizeof st);
    memset(&in, 0, sizeof in);
    expect(zchar_step(&st, &cfg, &in, 0.0, up, 0.05), "coyote ground");
    expect(st.grounded == 1, "coyote grounded");
    expect(zchar_step(&st, &cfg, &in, -10.0, up, 0.05), "coyote leave");
    expect(st.grounded == 0, "coyote airborne");
    expect(st.coyote_timer > 0.0, "coyote armed");
    in.jump = 1;
    expect(zchar_step(&st, &cfg, &in, -10.0, up, 0.05), "coyote jump");
    expect(st.vel[1] == cfg.jump_speed, "coyote jump speed");
}

static void test_steep(void)
{
    struct zchar_state st;
    struct zchar_cfg cfg = char_cfg();
    struct zchar_input in;
    double n[3] = {0.8, 0.6, 0.0};
    int i;
    memset(&st, 0, sizeof st);
    memset(&in, 0, sizeof in);
    cfg.slope_limit_cos = 0.7;
    for (i = 0; i < 5; i++)
        expect(zchar_step(&st, &cfg, &in, 0.0, n, 0.05), "steep step");
    expect(st.grounded == 0, "steep not grounded");
    expect(st.vel[0] > 1.0, "steep slides downhill +X");
}

static void test_buffer(void)
{
    struct zchar_state st;
    struct zchar_cfg cfg = char_cfg();
    struct zchar_input in;
    double up[3] = {0.0, 1.0, 0.0};
    int i;
    int jumped = 0;
    memset(&st, 0, sizeof st);
    memset(&in, 0, sizeof in);
    st.pos[1] = 1.2;
    st.vel[1] = -6.0;
    in.jump = 1;
    expect(zchar_step(&st, &cfg, &in, 0.0, up, 0.05), "buffer press");
    in.jump = 0;
    for (i = 0; i < 40; i++) {
        expect(zchar_step(&st, &cfg, &in, 0.0, up, 0.05), "buffer fall");
        if (st.vel[1] == cfg.jump_speed)
            jumped = 1;
    }
    expect(jumped == 1, "buffer fires on landing");
}

static void test_char_closed(void)
{
    struct zchar_state st;
    struct zchar_state saved;
    struct zchar_cfg cfg = char_cfg();
    struct zchar_input in;
    double up[3] = {0.0, 1.0, 0.0};
    double bad[3] = {0.0, NAN, 0.0};
    memset(&st, 0, sizeof st);
    st.pos[0] = 1.0;
    st.vel[1] = 2.0;
    saved = st;
    memset(&in, 0, sizeof in);
    expect(!zchar_step(&st, &cfg, &in, 0.0, up, 0.0), "dt zero");
    expect(memcmp(&st, &saved, sizeof st) == 0, "dt zero untouched");
    expect(!zchar_step(&st, &cfg, &in, 0.0, up, -0.1), "dt neg");
    expect(memcmp(&st, &saved, sizeof st) == 0, "dt neg untouched");
    expect(!zchar_step(&st, &cfg, &in, NAN, up, 0.05), "nan ground");
    expect(memcmp(&st, &saved, sizeof st) == 0, "nan ground untouched");
    expect(!zchar_step(&st, &cfg, &in, 0.0, bad, 0.05), "nan normal");
    expect(memcmp(&st, &saved, sizeof st) == 0, "nan normal untouched");
    in.wish_x = INFINITY;
    expect(!zchar_step(&st, &cfg, &in, 0.0, up, 0.05), "inf wish");
    expect(memcmp(&st, &saved, sizeof st) == 0, "inf wish untouched");
    st.vel[2] = NAN;
    saved = st;
    in.wish_x = 0.0;
    expect(!zchar_step(&st, &cfg, &in, 0.0, up, 0.05), "nan state");
    expect(memcmp(&st, &saved, sizeof st) == 0, "nan state untouched");
    st = saved;
    st.vel[2] = 0.0;
    saved = st;
    {
        double zero_n[3] = {0.0, 0.0, 0.0};
        expect(!zchar_step(&st, &cfg, &in, 0.0, zero_n, 0.05), "zero normal");
        expect(memcmp(&st, &saved, sizeof st) == 0, "zero normal untouched");
    }
}

static void test_jump_edges(void)
{
    struct zchar_state st;
    struct zchar_cfg cfg = char_cfg();
    struct zchar_input in;
    double up[3] = {0.0, 1.0, 0.0};

    cfg.jump_buffer_time = 0.0;
    memset(&st, 0, sizeof st);
    memset(&in, 0, sizeof in);
    expect(zchar_step(&st, &cfg, &in, 0.0, up, 0.05), "zero buf ground");
    in.jump = 1;
    expect(zchar_step(&st, &cfg, &in, 0.0, up, 0.05), "zero buf jump");
    expect(st.vel[1] == cfg.jump_speed, "zero buf fires");

    cfg = char_cfg();
    memset(&st, 0, sizeof st);
    memset(&in, 0, sizeof in);
    expect(zchar_step(&st, &cfg, &in, 0.0, up, 0.05), "live buf ground");
    st.jump_buffer = 0.05;
    expect(zchar_step(&st, &cfg, &in, 0.0, up, 0.05), "live buf step");
    expect(st.vel[1] == cfg.jump_speed, "live buf before expire");

    cfg.coyote_time = 0.05;
    memset(&st, 0, sizeof st);
    memset(&in, 0, sizeof in);
    expect(zchar_step(&st, &cfg, &in, 0.0, up, 0.05), "coyote edge ground");
    in.jump = 1;
    expect(zchar_step(&st, &cfg, &in, -10.0, up, 0.05), "coyote edge jump");
    expect(st.vel[1] == cfg.jump_speed, "coyote boundary jumps");

    memset(&st, 0, sizeof st);
    memset(&in, 0, sizeof in);
    expect(zchar_step(&st, &cfg, &in, 0.0, up, 0.05), "coyote end ground");
    expect(zchar_step(&st, &cfg, &in, -10.0, up, 0.05), "coyote end leave");
    expect(st.coyote_timer == 0.0, "coyote expired");
    in.jump = 1;
    expect(zchar_step(&st, &cfg, &in, -10.0, up, 0.05), "coyote end step");
    expect(st.vel[1] != cfg.jump_speed, "coyote expired refuses");
}

static struct zveh_car_cfg car_cfg(void)
{
    struct zveh_car_cfg c;
    memset(&c, 0, sizeof c);
    c.mass = 1000.0;
    c.wheelbase = 2.5;
    c.track = 1.5;
    c.max_steer = 0.45;
    c.steer_ref = 20.0;
    c.engine_force = 5000.0;
    c.brake_force = 20000.0;
    c.cornering = 8000.0;
    c.drag = 0.0;
    c.max_speed = 60.0;
    c.spring = 20000.0;
    c.damper = 4000.0;
    c.gravity = 10.0;
    c.travel = 0.5;
    return c;
}

static void test_car_drive(void)
{
    struct zveh_car car;
    struct zveh_car_cfg cfg = car_cfg();
    struct zveh_car_input in;
    int i;
    memset(&car, 0, sizeof car);
    memset(&in, 0, sizeof in);
    in.throttle = 1.0;
    for (i = 0; i < 60; i++)
        expect(zveh_car_step(&car, &cfg, &in, 1.0 / 60.0), "accel step");
    expect(car.vel[0] > 4.0, "accelerates");
    in.throttle = 0.0;
    in.brake = 1.0;
    for (i = 0; i < 90; i++)
        expect(zveh_car_step(&car, &cfg, &in, 1.0 / 60.0), "brake step");
    expect(fabs(car.vel[0]) < 0.05, "brakes to stop");
    expect(fabs(car.vel[2]) < 0.05, "no lateral creep");
}

static void test_car_slip(void)
{
    struct zveh_car pos;
    struct zveh_car neg;
    struct zveh_car_cfg cfg = car_cfg();
    struct zveh_car_input in;
    memset(&pos, 0, sizeof pos);
    memset(&neg, 0, sizeof neg);
    memset(&in, 0, sizeof in);
    pos.vel[2] = 1.0;
    neg.vel[2] = -1.0;
    expect(zveh_car_step(&pos, &cfg, &in, 1.0 / 60.0), "slip +");
    expect(zveh_car_step(&neg, &cfg, &in, 1.0 / 60.0), "slip -");
    expect(pos.vel[2] > 0.0 && pos.vel[2] < 1.0, "+lateral decays");
    expect(neg.vel[2] < 0.0 && neg.vel[2] > -1.0, "-lateral decays");
    expect(fabs(pos.vel[2] + neg.vel[2]) < 1.0e-9, "lateral symmetry");
}

static int speed_capped(double x, double y, double z, double cap)
{
    return hypot(hypot(x, y), z) <= cap + 1.0e-6;
}

static void test_car_turn_susp(void)
{
    struct zveh_car car;
    struct zveh_car_cfg cfg = car_cfg();
    struct zveh_car_input in;
    double target;
    int i;
    memset(&car, 0, sizeof car);
    memset(&in, 0, sizeof in);
    car.vel[0] = 12.0;
    in.steer = 1.0;
    for (i = 0; i < 60; i++)
        expect(zveh_car_step(&car, &cfg, &in, 1.0 / 60.0), "turn step");
    expect(fabs(car.yaw) > 0.05, "yaw changes");
    memset(&car, 0, sizeof car);
    target = (cfg.mass * cfg.gravity * 0.25) / cfg.spring;
    for (i = 0; i < 400; i++)
        expect(zveh_car_step(&car, &cfg, &in, 0.01), "susp step");
    expect(fabs(car.comp[0] - target) < 0.015, "susp eq 0");
    expect(fabs(car.comp[1] - target) < 0.015, "susp eq 1");
    expect(fabs(car.comp[2] - target) < 0.015, "susp eq 2");
    expect(fabs(car.comp[3] - target) < 0.015, "susp eq 3");
    expect(fabs(car.comp_v[0]) < 0.05, "susp settled");
}

static void test_car_closed(void)
{
    struct zveh_car car;
    struct zveh_car saved;
    struct zveh_car_cfg cfg = car_cfg();
    struct zveh_car_input in;
    memset(&car, 0, sizeof car);
    car.pos[0] = 3.0;
    saved = car;
    memset(&in, 0, sizeof in);
    in.throttle = NAN;
    expect(!zveh_car_step(&car, &cfg, &in, 0.016), "car nan");
    expect(memcmp(&car, &saved, sizeof car) == 0, "car nan untouched");
    in.throttle = 0.0;
    cfg.mass = 0.0;
    expect(!zveh_car_step(&car, &cfg, &in, 0.016), "car mass");
    expect(memcmp(&car, &saved, sizeof car) == 0, "car mass untouched");
    cfg = car_cfg();
    expect(!zveh_car_step(&car, &cfg, &in, INFINITY), "car dt");
    expect(memcmp(&car, &saved, sizeof car) == 0, "car dt untouched");
}

static struct zveh_aircraft_cfg air_cfg(void)
{
    struct zveh_aircraft_cfg c;
    memset(&c, 0, sizeof c);
    c.mass = 1000.0;
    c.wing_area = 16.0;
    c.lift_slope = 4.0;
    c.drag_coeff = 0.0396879;
    c.stall_speed = 40.0;
    c.stall_aoa = 0.45;
    c.stall_scale = 0.25;
    c.rho = 1.0;
    c.thrust_max = 800.0;
    c.gravity = 10.0;
    c.pitch_gain = 1.5;
    c.roll_gain = 1.5;
    c.yaw_gain = 0.8;
    c.ang_damp = 2.0;
    c.max_speed = 120.0;
    return c;
}

static void test_cruise(void)
{
    struct zveh_aircraft a;
    struct zveh_aircraft_cfg cfg = air_cfg();
    struct zveh_aircraft_input in;
    int i;
    memset(&a, 0, sizeof a);
    memset(&in, 0, sizeof in);
    a.vel[0] = 50.0;
    a.pitch = 0.125;
    in.throttle = 1.0;
    for (i = 0; i < 60; i++)
        expect(zveh_aircraft_step(&a, &cfg, &in, 1.0 / 60.0), "cruise step");
    expect(fabs(a.vel[1]) < 0.6, "cruise vertical speed");
    expect(fabs(a.pos[1]) < 0.6, "cruise altitude");
    expect(fabs(a.vel[0] - 50.0) < 2.0, "cruise speed");
}

static void test_pitch_throttle_stall(void)
{
    struct zveh_aircraft a;
    struct zveh_aircraft_cfg cfg = air_cfg();
    struct zveh_aircraft_input in;
    int i;
    memset(&a, 0, sizeof a);
    memset(&in, 0, sizeof in);
    a.vel[0] = 50.0;
    a.pitch = 0.125;
    in.throttle = 1.0;
    in.elevator = 1.0;
    for (i = 0; i < 90; i++)
        expect(zveh_aircraft_step(&a, &cfg, &in, 1.0 / 60.0), "climb step");
    expect(a.pitch > 0.2, "pitch climbs");
    expect(a.pos[1] > 1.0, "altitude climbs");

    memset(&a, 0, sizeof a);
    memset(&in, 0, sizeof in);
    cfg.stall_speed = 0.0;
    cfg.thrust_max = 8000.0;
    cfg.drag_coeff = 0.01;
    a.vel[0] = 10.0;
    in.throttle = 1.0;
    for (i = 0; i < 60; i++)
        expect(zveh_aircraft_step(&a, &cfg, &in, 1.0 / 60.0), "throttle step");
    expect(a.vel[0] > 14.0, "throttle accelerates");

    cfg = air_cfg();
    memset(&a, 0, sizeof a);
    memset(&in, 0, sizeof in);
    a.vel[0] = 15.0;
    a.pitch = 0.125;
    in.throttle = 1.0;
    for (i = 0; i < 30; i++)
        expect(zveh_aircraft_step(&a, &cfg, &in, 1.0 / 60.0), "stall step");
    expect(a.vel[1] < -3.0, "stall falls");
}

static void test_air_closed(void)
{
    struct zveh_aircraft a;
    struct zveh_aircraft saved;
    struct zveh_aircraft_cfg cfg = air_cfg();
    struct zveh_aircraft_input in;
    memset(&a, 0, sizeof a);
    a.pos[1] = 4.0;
    saved = a;
    memset(&in, 0, sizeof in);
    in.elevator = NAN;
    expect(!zveh_aircraft_step(&a, &cfg, &in, 0.016), "air nan");
    expect(memcmp(&a, &saved, sizeof a) == 0, "air nan untouched");
}

static void test_extreme_speed(void)
{
    struct zchar_state st;
    struct zchar_cfg ccfg = char_cfg();
    struct zchar_input cin;
    struct zveh_car car;
    struct zveh_car_cfg vcfg = car_cfg();
    struct zveh_car_input vin;
    struct zveh_aircraft craft;
    struct zveh_aircraft_cfg acfg = air_cfg();
    struct zveh_aircraft_input ain;
    double up[3] = {0.0, 1.0, 0.0};
    memset(&st, 0, sizeof st);
    memset(&cin, 0, sizeof cin);
    cin.wish_x = 1.0e200;
    cin.wish_z = 1.0e200;
    expect(zchar_step(&st, &ccfg, &cin, 0.0, up, 0.05), "huge wish");
    expect(st.vel[0] > 0.0, "huge wish moves");
    expect(speed_capped(st.vel[0], 0.0, st.vel[2], ccfg.max_speed), "char cap");
    memset(&st, 0, sizeof st);
    st.vel[0] = DBL_MAX;
    st.vel[2] = DBL_MAX;
    memset(&cin, 0, sizeof cin);
    expect(zchar_step(&st, &ccfg, &cin, 0.0, up, 0.05), "dbl char");
    expect(speed_capped(st.vel[0], 0.0, st.vel[2], ccfg.max_speed), "char dbl cap");

    memset(&car, 0, sizeof car);
    memset(&vin, 0, sizeof vin);
    car.vel[0] = DBL_MAX;
    car.vel[1] = DBL_MAX;
    car.vel[2] = 1.0e200;
    expect(zveh_car_step(&car, &vcfg, &vin, 0.05), "dbl car");
    expect(speed_capped(car.vel[0], car.vel[1], car.vel[2], vcfg.max_speed),
           "car 3d cap");

    memset(&craft, 0, sizeof craft);
    memset(&ain, 0, sizeof ain);
    craft.vel[0] = DBL_MAX;
    craft.vel[1] = 1.0e200;
    craft.vel[2] = -DBL_MAX;
    expect(zveh_aircraft_step(&craft, &acfg, &ain, 0.05), "dbl air");
    expect(speed_capped(craft.vel[0], craft.vel[1], craft.vel[2], acfg.max_speed),
           "air 3d cap");
}

static int64_t sum_ccy(const struct zecon_ledger *b, int ccy)
{
    int64_t s = 0;
    int32_t i;
    for (i = 0; i < b->n_accounts; i++)
        s += b->bal[i][ccy];
    return s;
}

static void test_transfer_quote(void)
{
    struct zecon_ledger book;
    struct zecon_pool pool;
    struct zecon_ledger saved;
    struct zecon_pool psaved;
    int64_t cost = -1;
    int64_t got = 0;
    expect(zecon_init(&book, 2, 2), "init");
    expect(zecon_set(&book, 0, 0, 50), "set a");
    expect(zecon_set(&book, 1, 0, 7), "set b");
    expect(zecon_transfer(&book, 0, 1, 0, 11), "xfer");
    expect(sum_ccy(&book, 0) == 57, "xfer sum");
    expect(zecon_get(&book, 0, 0, &got) && got == 39, "xfer from");
    saved = book;
    expect(!zecon_transfer(&book, 0, 1, 0, 1000), "short");
    expect(memcmp(&book, &saved, sizeof book) == 0, "short untouched");
    expect(zecon_set(&book, 1, 0, INT64_MAX - 5), "near max");
    saved = book;
    expect(!zecon_transfer(&book, 0, 1, 0, 10), "overflow");
    expect(memcmp(&book, &saved, sizeof book) == 0, "overflow untouched");

    memset(&pool, 0, sizeof pool);
    pool.mode = ZECON_PRODUCT;
    pool.reserve_out = 100;
    pool.reserve_in = 100;
    expect(zecon_quote_buy(&pool, 10, &cost), "product quote");
    expect(cost == 12, "product cost 12");
    pool.mode = ZECON_LINEAR;
    pool.linear_price = 3;
    pool.reserve_out = 9;
    expect(zecon_quote_buy(&pool, 4, &cost) && cost == 12, "linear cost");
    expect(!zecon_quote_buy(&pool, 0, &cost), "qty zero");
    expect(!zecon_quote_buy(&pool, -3, &cost), "qty neg");
    psaved = pool;
    saved = book;
    expect(!zecon_execute_trade(&book, &pool, 0, 0, 1, -1), "trade neg");
    expect(memcmp(&book, &saved, sizeof book) == 0, "trade book");
    expect(memcmp(&pool, &psaved, sizeof pool) == 0, "trade pool");

    expect(zecon_set(&book, 0, 0, 1000), "pay seed");
    expect(zecon_set(&book, 0, 1, INT64_MAX - 1), "good near max");
    pool.mode = ZECON_LINEAR;
    pool.linear_price = 1;
    pool.reserve_out = 10;
    pool.reserve_in = 10;
    saved = book;
    psaved = pool;
    expect(!zecon_execute_trade(&book, &pool, 0, 0, 1, 4), "trade overflow");
    expect(memcmp(&book, &saved, sizeof book) == 0, "trade overflow book");
    expect(memcmp(&pool, &psaved, sizeof pool) == 0, "trade overflow pool");
    book.n_accounts = ZECON_MAX_ACCOUNTS + 8;
    saved = book;
    expect(!zecon_transfer(&book, 20, 1, 0, 1), "acct bound");
    expect(memcmp(&book, &saved, sizeof book) == 0, "acct bound book");
    expect(!zecon_execute_trade(&book, &pool, 20, 0, 1, 1), "trade acct bound");
    expect(memcmp(&book, &saved, sizeof book) == 0, "trade acct book");
    expect(memcmp(&pool, &psaved, sizeof pool) == 0, "trade acct pool");
    book.n_accounts = 2;
    book.n_ccy = ZECON_MAX_CCY + 3;
    saved = book;
    expect(!zecon_transfer(&book, 0, 1, 6, 1), "ccy bound");
    expect(memcmp(&book, &saved, sizeof book) == 0, "ccy bound book");
}

static uint64_t xorshift(uint64_t *s)
{
    uint64_t x = *s;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *s = x;
    return x;
}

static void test_economy_random(void)
{
    struct zecon_ledger book;
    struct zecon_pool pool;
    int64_t gold0;
    int64_t wood0;
    uint64_t rng = 0x123456789abcdefull;
    int i;
    int traded = 0;
    expect(zecon_init(&book, 4, 2), "rand init");
    for (i = 0; i < 4; i++)
        expect(zecon_set(&book, i, 0, 20000), "seed gold");
    memset(&pool, 0, sizeof pool);
    pool.mode = ZECON_PRODUCT;
    pool.reserve_out = 80000;
    pool.reserve_in = 80000;
    gold0 = sum_ccy(&book, 0) + pool.reserve_in;
    wood0 = sum_ccy(&book, 1) + pool.reserve_out;
    for (i = 0; i < 1000; i++) {
        int buyer = (int)(xorshift(&rng) % 4u);
        int64_t qty = (int64_t)(1u + (xorshift(&rng) % 5u));
        if (zecon_execute_trade(&book, &pool, buyer, 0, 1, qty))
            traded++;
    }
    expect(traded > 100, "trades changed balances");
    expect(pool.reserve_in != 80000, "pool balance changed");
    expect(sum_ccy(&book, 0) + pool.reserve_in == gold0, "gold conserved");
    expect(sum_ccy(&book, 1) + pool.reserve_out == wood0, "wood conserved");
}

static uint64_t car_hash(const struct zveh_car *car)
{
    return zreplay_fnv(14695981039346656037ull, car, sizeof *car);
}

static void test_replay(void)
{
    struct zreplay_input inputs[32];
    struct zreplay_checkpoint checks[32];
    struct zreplay_stream stream;
    struct zveh_car car;
    struct zveh_car_cfg cfg = car_cfg();
    struct zveh_car_input cin;
    struct zreplay_input frame;
    uint64_t digest;
    uint64_t saved_hash[16];
    uint32_t index = 99;
    int i;
    memset(&car, 0, sizeof car);
    memset(&cin, 0, sizeof cin);
    cin.throttle = 1.0;
    cin.steer = 0.25;
    expect(zreplay_init(&stream, inputs, 32, checks, 32), "replay init");
    for (i = 0; i < 16; i++) {
        memset(&frame, 0, sizeof frame);
        frame.tick = (uint64_t)i;
        frame.data[0] = 1;
        frame.data[1] = 25;
        expect(zveh_car_step(&car, &cfg, &cin, 1.0 / 60.0), "rec step");
        saved_hash[i] = car_hash(&car);
        expect(zreplay_record(&stream, &frame, (i % 4) == 0, saved_hash[i]),
               "record");
    }
    digest = zreplay_digest(&stream);
    expect(zreplay_verify_digest(&stream, digest), "digest");
    expect(zreplay_seek_tick(&stream, 7, &index) && index == 7, "seek 7");
    expect(!zreplay_seek_tick(&stream, 40, &index), "seek miss");

    memset(&car, 0, sizeof car);
    for (i = 0; i < 16; i++) {
        uint64_t h = 0;
        expect(zreplay_at(&stream, (uint32_t)i, &frame), "at");
        expect(frame.tick == (uint64_t)i, "tick order");
        expect(zveh_car_step(&car, &cfg, &cin, 1.0 / 60.0), "replay step");
        expect(car_hash(&car) == saved_hash[i], "bit exact");
        if ((i % 4) == 0) {
            expect(zreplay_checkpoint_at(&stream, (uint64_t)i, &h), "ck");
            expect(h == saved_hash[i], "ck hash");
        }
    }
    inputs[3].data[0] ^= 1u;
    expect(!zreplay_verify_digest(&stream, digest), "tamper");
}

static void test_replay_edges(void)
{
    struct zreplay_input inputs[4];
    struct zreplay_checkpoint checks[4];
    struct zreplay_stream stream;
    struct zreplay_stream saved;
    struct zreplay_input frame;
    struct zreplay_input got;
    uint64_t digest;
    uint64_t h = 0;
    int i;
    memset(inputs, 0, sizeof inputs);
    memset(checks, 0, sizeof checks);
    expect(zreplay_init(&stream, inputs, 4, checks, 4), "wrap init");
    for (i = 0; i < 6; i++) {
        memset(&frame, 0, sizeof frame);
        frame.tick = (uint64_t)i;
        frame.data[0] = (uint8_t)i;
        expect(zreplay_record(&stream, &frame, i == 5, 0x11ull), "wrap rec");
    }
    expect(zreplay_at(&stream, 0, &got) && got.tick == 2, "wrap oldest");
    expect(zreplay_at(&stream, 3, &got) && got.tick == 5, "wrap newest");
    expect(zreplay_checkpoint_at(&stream, 5, &h) && h == 0x11ull, "wrap ck");
    digest = zreplay_digest(&stream);
    checks[stream.check_head == 0 ? 3 : stream.check_head - 1].state_hash ^= 1ull;
    expect(!zreplay_verify_digest(&stream, digest), "ck tamper");

    expect(zreplay_init(&stream, inputs, 4, checks, 4), "desc init");
    memset(&frame, 0, sizeof frame);
    frame.tick = 5;
    expect(zreplay_record(&stream, &frame, 0, 0), "desc first");
    saved = stream;
    frame.tick = 4;
    expect(!zreplay_record(&stream, &frame, 0, 0), "desc reject");
    expect(memcmp(&stream, &saved, sizeof stream) == 0, "desc untouched");

    stream.input_count = 5;
    expect(!zreplay_verify_digest(&stream, 0), "bad count digest 0");
    stream = saved;
    stream.input_head = stream.input_cap;
    expect(!zreplay_verify_digest(&stream, 0), "bad head digest 0");
    stream = saved;
    stream.input_cap = 0;
    expect(!zreplay_verify_digest(&stream, 0), "bad cap digest 0");
}

static void test_bench(void)
{
    static struct zveh_car cars[1000];
    struct zveh_car_cfg cfg = car_cfg();
    struct zveh_car_input in;
    clock_t t0;
    clock_t t1;
    long ms;
    int i;
    int k;
    memset(cars, 0, sizeof cars);
    memset(&in, 0, sizeof in);
    in.throttle = 1.0;
    in.steer = 0.15;
    t0 = clock();
    for (k = 0; k < 600; k++) {
        for (i = 0; i < 1000; i++)
            expect(zveh_car_step(&cars[i], &cfg, &in, 1.0 / 60.0), "bench");
    }
    t1 = clock();
    expect(t1 != (clock_t)-1, "clock");
    ms = (long)((t1 - t0) * 1000 / CLOCKS_PER_SEC);
    printf("benchmark_ms %ld\n", ms);
    expect(isfinite(cars[0].pos[0]), "bench finite");
    expect(fabs(cars[0].vel[0]) <= cfg.max_speed + 1.0e-6, "bench bound");
}

int main(void)
{
    test_coyote();
    test_steep();
    test_buffer();
    test_char_closed();
    test_jump_edges();
    test_car_drive();
    test_car_slip();
    test_car_turn_susp();
    test_car_closed();
    test_cruise();
    test_pitch_throttle_stall();
    test_air_closed();
    test_extreme_speed();
    test_transfer_quote();
    test_economy_random();
    test_replay();
    test_replay_edges();
    test_bench();
    if (g_fail) {
        fprintf(stderr, "zvehicle tests failed %d\n", g_fail);
        return 1;
    }
    printf("zvehicle tests ok\n");
    return 0;
}
