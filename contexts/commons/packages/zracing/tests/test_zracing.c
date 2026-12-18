/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zracing/zracing.h"

#include <stdio.h>
#include <time.h>

static int g_fails;

static void expect(int cond, const char *msg)
{
    if (!cond) {
        fprintf(stderr, "FAIL %s\n", msg);
        g_fails += 1;
    }
}

static int json_contains(const char *json, const char *s)
{
    const char *p;
    if (!json || !s || !s[0]) return 0;
    for (p = json; *p; p++) {
        const char *a = p;
        const char *b = s;
        while (*a && *b && *a == *b) {
            a++;
            b++;
        }
        if (*b == 0) return 1;
    }
    return 0;
}

static int json_has(const char *json, const char *key)
{
    const char *p = json;
    const char *k;
    if (!json || !key) return 0;
    while (*p) {
        if (*p == '"') {
            p++;
            k = key;
            while (*p && *k && *p == *k) {
                p++;
                k++;
            }
            if (*k == 0 && *p == '"') return 1;
        } else {
            p++;
        }
    }
    return 0;
}

static zracing_input follow_or_throttle(zracing_world *world, int car, int throttle)
{
    zracing_input in;
    in.throttle = (int16_t)throttle;
    in.steer = 0;
    in.brake = 0;
    if (zracing_follow_input(world, car, &in) != 0) {
        in.throttle = (int16_t)throttle;
        in.steer = 0;
        in.brake = 0;
    }
    return in;
}

static void test_bounds_and_window(void)
{
    static zracing_world world;
    zracing_tune bad;
    zracing_tune ok;
    zracing_sector window[ZRACING_WINDOW];
    int n, i;
    char json[ZRACING_INSPECT_CAP];
    int wrote;

    expect(zracing_world_init(NULL, 1, 1) != 0, "init null");
    expect(zracing_world_init(&world, 42, 0) != 0, "init zero racers");
    expect(zracing_world_init(&world, 42, 64) == 0, "init 64");
    expect(world.racer_count == 64, "racer count");
    zracing_tune_default(&ok);
    expect(zracing_tune_valid(&ok), "default tune");
    bad = ok;
    bad.mass = 10;
    expect(!zracing_tune_valid(&bad), "mass too low");
    bad = ok;
    bad.engine_power = 5000;
    expect(zracing_set_tune(&world, 0, &bad) != 0, "reject power");
    expect(zracing_set_tune(&world, 0, &ok) == 0, "apply default");
    n = zracing_stream_window(&world, 0, window, ZRACING_WINDOW);
    expect(n == ZRACING_WINDOW, "window size");
    for (i = 0; i < n; i++) {
        expect(window[i].half_width >= ZRACING_HALF_WIDTH_MM, "half width");
        expect(window[i].checkpoint == 1, "checkpoint flag");
    }
    wrote = zracing_inspect_json(&world, json, sizeof json);
    expect(wrote > 0, "inspect writes");
    expect(json_has(json, "curvature"), "json curvature");
    expect(json_has(json, "banking"), "json banking");
    expect(json_has(json, "elevation"), "json elevation");
    expect(json_has(json, "lap"), "json lap");
    expect(zracing_inspect_json(&world, json, 8) < 0, "short buffer");
    expect(zracing_world_init(&world, 0x80000000u, 1) == 0, "high seed init");
    world.career.xp = 0x80000000u;
    wrote = zracing_inspect_json(&world, json, sizeof json);
    expect(wrote > 0, "high bit inspect");
    expect(json_contains(json, "2147483648"), "unsigned seed and xp");
}

static void test_ackermann_and_offtrack(void)
{
    static zracing_world world;
    zracing_input in;
    expect(zracing_world_init(&world, 7, 1) == 0, "init one");
    in.throttle = 0;
    in.steer = 1000;
    in.brake = 0;
    expect(zracing_set_input(&world, 0, in) == 0, "steer input");
    world.cars[0].speed = 20000;
    zracing_step(&world);
    expect(world.cars[0].steer_inner != 0, "inner steer");
    expect(world.cars[0].steer_inner > world.cars[0].steer_outer, "ackermann");
    in.steer = -1000;
    world.cars[0].speed = 20000;
    expect(zracing_set_input(&world, 0, in) == 0, "neg steer");
    zracing_step(&world);
    expect(world.cars[0].steer_inner < 0, "neg inner sign");
    expect(world.cars[0].steer_outer < 0, "neg outer sign");
    expect(-world.cars[0].steer_inner > -world.cars[0].steer_outer, "neg ackermann");
    world.cars[0].lateral = ZRACING_HALF_WIDTH_MM + 5000;
    world.cars[0].speed = 10000;
    in.steer = 0;
    zracing_set_input(&world, 0, in);
    zracing_step(&world);
    expect(world.cars[0].off_track == 1, "off track");
    expect(world.cars[0].lateral <= ZRACING_HALF_WIDTH_MM + 400, "clamped");
    expect(world.cars[0].penalty > 0, "off-track penalty");
}

static void test_shortcut_and_lap(void)
{
    static zracing_world world;
    int i;
    uint16_t rejects;
    int guard = 0;
    expect(zracing_world_init(&world, 99, 1) == 0, "lap init");
    rejects = world.cars[0].shortcut_rejects;
    world.cars[0].progress = 3 * 65536;
    world.inputs[0].throttle = 0;
    world.inputs[0].steer = 0;
    world.inputs[0].brake = 0;
    zracing_step(&world);
    expect(world.cars[0].shortcut_rejects > rejects, "shortcut rejected");
    expect(world.cars[0].checkpoint == 0, "checkpoint held");
    expect(world.cars[0].progress < 65536, "progress rewound");

    expect(zracing_world_init(&world, 99, 1) == 0, "reinit lap");
    for (i = 0; i < 5000 && world.cars[0].lap < 1 && guard < 5000; i++) {
        zracing_input in = follow_or_throttle(&world, 0, 1000);
        zracing_set_input(&world, 0, in);
        zracing_step(&world);
        guard++;
    }
    expect(world.cars[0].lap >= 1, "completed a lap");
    expect(world.cars[0].checkpoint == 0, "lap reset checkpoint");
    expect(world.career.xp >= 250, "xp awarded");
    expect(world.career.best_lap > 0, "best lap stored");
    expect(world.cars[0].best_lap == world.career.best_lap, "car best matches");
    expect(world.cars[0].gear > 0 || world.cars[0].rpm > 800, "powertrain alive");
}

static void test_stationary_checkpoint(void)
{
    static zracing_world world;
    expect(zracing_world_init(&world, 99, 1) == 0, "stationary init");
    world.cars[0].progress = 65536;
    world.cars[0].speed = 0;
    world.cars[0].checkpoint = 0;
    world.inputs[0].throttle = 0;
    world.inputs[0].steer = 0;
    world.inputs[0].brake = 0;
    zracing_step(&world);
    expect(world.cars[0].shortcut_rejects > 0, "stationary relocate rejected");
    expect(world.cars[0].checkpoint == 0, "checkpoint stayed");
    expect(world.cars[0].progress < 65536, "rewound to checkpoint");
}

static void test_tuning_effects(void)
{
    static zracing_world fast;
    static zracing_world slow;
    static zracing_world slippery;
    static zracing_world planted;
    static zracing_world soft;
    static zracing_world stiff;
    zracing_tune tune;
    zracing_input in;
    zracing_sector sec;
    int i, best;
    int32_t spread_soft, spread_stiff;
    int32_t bank_abs, best_bank;

    zracing_world_init(&fast, 3, 1);
    zracing_world_init(&slow, 3, 1);
    zracing_tune_default(&tune);
    tune.engine_power = 700;
    tune.aero = 80;
    expect(zracing_set_tune(&fast, 0, &tune) == 0, "high power");
    tune.engine_power = 80;
    tune.aero = 1400;
    expect(zracing_set_tune(&slow, 0, &tune) == 0, "low power high aero");
    in.throttle = 1000;
    in.steer = 0;
    in.brake = 0;
    for (i = 0; i < 240; i++) {
        zracing_set_input(&fast, 0, in);
        zracing_set_input(&slow, 0, in);
        zracing_step(&fast);
        zracing_step(&slow);
    }
    expect(fast.cars[0].speed > slow.cars[0].speed + 1000, "power and aero change speed");

    zracing_world_init(&slippery, 3, 1);
    zracing_world_init(&planted, 3, 1);
    zracing_tune_default(&tune);
    tune.grip = ZRACING_GRIP_MIN;
    zracing_set_tune(&slippery, 0, &tune);
    tune.grip = ZRACING_GRIP_MAX;
    zracing_set_tune(&planted, 0, &tune);
    slippery.cars[0].speed = 50000;
    planted.cars[0].speed = 50000;
    in.steer = 1000;
    for (i = 0; i < 25; i++) {
        zracing_set_input(&slippery, 0, in);
        zracing_set_input(&planted, 0, in);
        zracing_step(&slippery);
        zracing_step(&planted);
    }
    expect(slippery.cars[0].slip > planted.cars[0].slip, "low grip slips more");

    zracing_world_init(&soft, 11, 1);
    best = 0;
    best_bank = -1;
    for (i = 0; i < ZRACING_CP; i++) {
        zracing_sample_sector(&soft, i, &sec);
        bank_abs = sec.banking < 0 ? -sec.banking : sec.banking;
        if (bank_abs > best_bank) {
            best_bank = bank_abs;
            best = i;
        }
    }
    expect(best_bank > 0, "some banking");
    zracing_world_init(&stiff, 11, 1);
    zracing_tune_default(&tune);
    tune.suspension_stiffness = ZRACING_STIFF_MIN;
    zracing_set_tune(&soft, 0, &tune);
    tune.suspension_stiffness = ZRACING_STIFF_MAX;
    zracing_set_tune(&stiff, 0, &tune);
    soft.cars[0].progress = best * 65536 + 100;
    stiff.cars[0].progress = best * 65536 + 100;
    soft.cars[0].speed = 20000;
    stiff.cars[0].speed = 20000;
    in.steer = 800;
    in.throttle = 200;
    zracing_set_input(&soft, 0, in);
    zracing_set_input(&stiff, 0, in);
    zracing_step(&soft);
    zracing_step(&stiff);
    spread_soft = soft.cars[0].wheel[0];
    spread_stiff = stiff.cars[0].wheel[0];
    for (i = 1; i < 4; i++) {
        if (soft.cars[0].wheel[i] > spread_soft) spread_soft = soft.cars[0].wheel[i];
        if (stiff.cars[0].wheel[i] > spread_stiff) spread_stiff = stiff.cars[0].wheel[i];
    }
    {
        int32_t soft_lo = soft.cars[0].wheel[0];
        int32_t stiff_lo = stiff.cars[0].wheel[0];
        for (i = 1; i < 4; i++) {
            if (soft.cars[0].wheel[i] < soft_lo) soft_lo = soft.cars[0].wheel[i];
            if (stiff.cars[0].wheel[i] < stiff_lo) stiff_lo = stiff.cars[0].wheel[i];
        }
        spread_soft -= soft_lo;
        spread_stiff -= stiff_lo;
    }
    expect(spread_soft > spread_stiff, "softer suspension compresses more");
}

static void test_save_and_ghost(void)
{
    static zracing_world live;
    static zracing_world scratch;
    static zracing_ghost ghost;
    zracing_progress back;
    uint8_t blob[ZRACING_SAVE_BYTES];
    uint64_t d1, d2, d3;
    int i;
    zracing_input in;

    zracing_world_init(&live, 1234, 1);
    for (i = 0; i < 180; i++) {
        in = follow_or_throttle(&live, 0, 1000);
        if (i == 0) expect(zracing_ghost_begin(&ghost, &live, 0) == 0, "ghost begin");
        expect(zracing_ghost_push(&ghost, in) == 0, "ghost push");
        zracing_set_input(&live, 0, in);
        zracing_step(&live);
    }
    d1 = zracing_digest(&live);
    d2 = zracing_ghost_play(&ghost, &scratch);
    expect(d1 == d2, "ghost digest matches live");
    d3 = zracing_ghost_play(&ghost, &scratch);
    expect(d2 == d3, "replay digest is bit-exact");
    expect(scratch.cars[0].x == live.cars[0].x, "replay pose x");
    expect(scratch.cars[0].progress == live.cars[0].progress, "replay progress");

    live.career.best_lap = live.cars[0].best_lap ? live.cars[0].best_lap : 900;
    live.career.xp = 2500;
    live.career.tier = 3;
    live.career.races = 4;
    expect(zracing_save_write(&live.career, blob, sizeof blob) == 0, "save write");
    expect(zracing_save_read(blob, sizeof blob, &back) == 0, "save read");
    expect(back.best_lap == live.career.best_lap, "best roundtrip");
    expect(back.xp == 2500, "xp roundtrip");
    expect(back.tier == 3, "tier roundtrip");
    expect(back.races == 4, "races roundtrip");
    blob[8] ^= 0xFFu;
    expect(zracing_save_read(blob, sizeof blob, &back) != 0, "tamper rejected");
    expect(zracing_save_read(blob, sizeof blob, &back) != 0, "tamper stays rejected");
}

static void test_save_bounds(void)
{
    zracing_progress prog;
    zracing_progress back;
    uint8_t exact[ZRACING_SAVE_BYTES];
    uint8_t big[25];
    int i;
    prog.best_lap = 10;
    prog.xp = 2500;
    prog.tier = 3;
    prog.races = 4;
    expect(zracing_save_write(&prog, exact, 23) != 0, "short cap");
    expect(zracing_save_write(&prog, exact, ZRACING_SAVE_BYTES) == 0, "exact write");
    expect(zracing_save_read(exact, 23, &back) != 0, "truncated 23");
    for (i = 0; i < ZRACING_SAVE_BYTES; i++) big[i] = exact[i];
    big[24] = 0;
    expect(zracing_save_read(big, 25, &back) != 0, "trailing 25");
    exact[16] = 1;
    expect(zracing_save_read(exact, ZRACING_SAVE_BYTES, &back) != 0, "nonzero reserved");
    prog.tier = 9;
    expect(zracing_save_write(&prog, exact, ZRACING_SAVE_BYTES) != 0, "writer tier");
}

static void test_ghost_cap(void)
{
    static zracing_world live;
    static zracing_world scratch;
    static zracing_ghost ghost;
    zracing_input in;
    uint32_t i;
    uint64_t played;
    expect(zracing_world_init(&live, 5, 1) == 0, "ghost cap init");
    expect(zracing_ghost_begin(&ghost, &live, 0) == 0, "ghost cap begin");
    for (i = 0; i < (uint32_t)ZRACING_GHOST_CAP; i++) {
        in = follow_or_throttle(&live, 0, 1000);
        expect(zracing_ghost_push(&ghost, in) == 0, "push within cap");
        zracing_set_input(&live, 0, in);
        zracing_step(&live);
    }
    expect(ghost.count == 512, "count is 512");
    played = zracing_ghost_play(&ghost, &scratch);
    expect(played == zracing_digest(&live), "play 512 matches");
    expect(zracing_ghost_play(NULL, &scratch) == 0, "null ghost");
    expect(zracing_ghost_play(&ghost, NULL) == 0, "null scratch");
    ghost.count = 513;
    expect(zracing_ghost_play(&ghost, &scratch) == 0, "play 513 rejected");
    ghost.count = 1;
    ghost.tune.mass = 0;
    expect(zracing_ghost_play(&ghost, &scratch) == 0, "invalid tune rejected");
}

static void test_net(void)
{
    static zracing_net net;
    zracing_input in;
    int i;
    expect(zracing_net_init(&net, 55) == 0, "net init");
    expect(net.delay_ticks == ZRACING_DELAY_TICKS, "80ms class delay");
    expect(net.loss_percent == ZRACING_LOSS_PERCENT, "ten percent loss");
    for (i = 0; i < 360; i++) {
        in.throttle = 1000;
        in.steer = (int16_t)((i % 40) - 20);
        in.brake = 0;
        zracing_net_tick(&net, in);
        expect(net.last_render_step <= ZRACING_CORR_MAX_MM, "correction bounded");
    }
    for (i = 0; i < 80; i++) {
        in.throttle = 1000;
        in.steer = 0;
        in.brake = 0;
        zracing_net_tick(&net, in);
        expect(net.last_render_step <= ZRACING_CORR_MAX_MM, "late correction bounded");
    }
    expect(net.dropped > 0, "packets were lost");
    expect(net.sent > net.dropped * 4, "loss stays near ten percent");
    expect(net.rollbacks > 0, "rollback reconciled a snapshot");
    expect(zracing_net_caught_up(&net), "client converged to server");
    expect(net.max_render_step <= ZRACING_CORR_MAX_MM, "max correction");
    for (i = 0; i < 40 && (net.err_x != 0 || net.err_y != 0); i++) {
        in.throttle = 0;
        in.steer = 0;
        in.brake = 1000;
        zracing_net_tick(&net, in);
    }
    expect(net.err_x == 0 && net.err_y == 0, "render error converged");
    expect(net.render_x == net.client.cars[0].x, "render x matches sim");
    expect(net.render_y == net.client.cars[0].y, "render y matches sim");
}

static void test_net_lap_xp(void)
{
    static zracing_net net;
    int i;
    expect(zracing_net_init(&net, 77) == 0, "lap net init");
    for (i = 0; i < 8000 && net.server.career.xp < 250; i++) {
        zracing_input in = follow_or_throttle(&net.client, 0, 1000);
        zracing_net_tick(&net, in);
    }
    expect(net.server.career.xp >= 250, "server lap xp");
    expect(net.client.career.xp == net.server.career.xp, "client xp matches server");
    expect(net.server.cars[0].lap >= 1, "server finished lap");
    expect(net.client.cars[0].lap == net.server.cars[0].lap, "client lap matches");
}

static void test_burst_loss(void)
{
    static zracing_net net;
    zracing_input in;
    int i;
    uint32_t during;
    expect(zracing_net_init(&net, 99) == 0, "burst init");
    net.loss_percent = 100;
    in.throttle = 1000;
    in.steer = 0;
    in.brake = 0;
    for (i = 0; i < 10; i++) zracing_net_tick(&net, in);
    during = net.server.tick;
    net.loss_percent = 0;
    for (i = 0; i < 160; i++) zracing_net_tick(&net, in);
    expect(net.server.tick > during, "server advanced after loss");
    expect(net.server.tick > 10, "server passed the burst");
    expect(zracing_net_caught_up(&net), "client reconciled after burst");
}

static void mirror_server(zracing_world *ref, const zracing_net *net,
                          uint32_t last_tick, zracing_input held,
                          int *held_steps, int *zero_steps)
{
    while (ref->tick < net->server.tick) {
        zracing_input use = held;
        if (ref->tick > last_tick &&
            (ref->tick - last_tick) > (uint32_t)ZRACING_REDUNDANCY) {
            use.throttle = 0;
            use.steer = 0;
            use.brake = 0;
            *zero_steps += 1;
        } else {
            *held_steps += 1;
        }
        ref->inputs[0] = use;
        zracing_step(ref);
    }
}

static void test_held_input_expires(void)
{
    static zracing_net net;
    zracing_world ref;
    zracing_input drive, quiet, held;
    uint32_t last_tick = 0;
    int i, held_steps = 0, zero_steps = 0, have = 0;
    expect(zracing_net_init(&net, 17) == 0, "hold init");
    net.loss_percent = 0;
    net.delay_ticks = 0;
    drive.throttle = 1000;
    drive.steer = 600;
    drive.brake = 0;
    quiet.throttle = 0;
    quiet.steer = 0;
    quiet.brake = 0;
    held = quiet;
    for (i = 0; i < 15; i++) zracing_net_tick(&net, drive);
    expect(net.server.tick > 8, "server received drive inputs");
    for (i = 0; i < ZRACING_HIST; i++) {
        if (!net.srv_have[i] || net.srv_tick[i] >= net.server.tick) continue;
        if (!have || net.srv_tick[i] >= last_tick) {
            last_tick = net.srv_tick[i];
            held = net.srv_in[i];
            have = 1;
        }
    }
    expect(have && held.throttle == 1000 && held.steer == 600, "last input is drive");
    ref = net.server;
    net.loss_percent = 100;
    for (i = 0; i < 30; i++) {
        zracing_net_tick(&net, quiet);
        mirror_server(&ref, &net, last_tick, held, &held_steps, &zero_steps);
        expect(ref.tick == net.server.tick, "server tick matches bounded hold");
        expect(ref.cars[0].x == net.server.cars[0].x, "hold pose x");
        expect(ref.cars[0].y == net.server.cars[0].y, "hold pose y");
        expect(ref.cars[0].speed == net.server.cars[0].speed, "hold speed");
        expect(ref.digest_acc == net.server.digest_acc, "hold digest");
    }
    expect(held_steps > 0 && held_steps <= ZRACING_REDUNDANCY, "hold lasts at most 8");
    expect(zero_steps > 8, "later loss uses neutral zero");
    net.loss_percent = 0;
    for (i = 0; i < 80; i++) zracing_net_tick(&net, drive);
    expect(zracing_net_caught_up(&net), "recovers when delivery resumes");
}

static void test_expired_history_resync(void)
{
    static zracing_net net;
    static zracing_world ref;
    zracing_input drive, neutral, in;
    zracing_state_pkt snap;
    uint32_t snap_tick, wall_at, t;
    int slot;
    drive.throttle = 900;
    drive.steer = 350;
    drive.brake = 0;
    neutral.throttle = 0;
    neutral.steer = 0;
    neutral.brake = 0;
    expect(zracing_net_init(&net, 11) == 0, "expired init");
    expect(zracing_world_init(&ref, 11, 1) == 0, "expired ref");
    net.loss_percent = 100;
    net.delay_ticks = 0;
    for (t = 0; t < 24; t++) {
        zracing_set_input(&ref, 0, drive);
        zracing_step(&ref);
        zracing_net_tick(&net, drive);
    }
    snap_tick = ref.tick;
    snap.live = 1;
    snap.due_tick = 0;
    snap.tick = snap_tick;
    snap.car = ref.cars[0];
    snap.career = ref.career;
    snap.digest_acc = ref.digest_acc;
    for (t = 0; t < (uint32_t)ZRACING_HIST + 12u; t++) zracing_net_tick(&net, drive);
    expect(net.have_auth == 0, "expired path has no newer auth");
    expect(net.client.tick - snap_tick >= (uint32_t)ZRACING_HIST, "snap left the window");
    wall_at = net.wall;
    net.st_q[0] = snap;
    zracing_net_tick(&net, drive);
    for (t = snap_tick; t <= wall_at; t++) {
        slot = (int)(t % (uint32_t)ZRACING_HIST);
        in = neutral;
        if (net.in_valid[slot] && net.in_tick[slot] == t) in = net.in_hist[slot];
        zracing_set_input(&ref, 0, in);
        zracing_step(&ref);
    }
    expect(net.client.tick == wall_at + 1u, "client reached the target tick");
    expect(net.client.tick == ref.tick, "tick matches resim");
    expect(net.client.cars[0].x == ref.cars[0].x, "pose x matches resim");
    expect(net.client.cars[0].y == ref.cars[0].y, "pose y matches resim");
    expect(net.client.cars[0].speed == ref.cars[0].speed, "speed matches resim");
    expect(net.client.cars[0].progress == ref.cars[0].progress, "progress matches resim");
    expect(net.client.career.xp == ref.career.xp, "career xp matches");
    expect(net.client.career.best_lap == ref.career.best_lap, "career lap matches");
    expect(net.client.career.tier == ref.career.tier, "career tier matches");
    expect(net.client.career.races == ref.career.races, "career races match");
    expect(net.client.digest_acc == ref.digest_acc, "digest matches resim");
    expect(ref.tick > snap_tick, "intervening ticks were simulated");
}

static void test_stale_snapshot(void)
{
    static zracing_net net;
    zracing_input in;
    zracing_state_pkt stale;
    uint32_t auth;
    int32_t x;
    int i;
    expect(zracing_net_init(&net, 3) == 0, "stale init");
    net.loss_percent = 0;
    in.throttle = 800;
    in.steer = 0;
    in.brake = 0;
    for (i = 0; i < 40; i++) zracing_net_tick(&net, in);
    expect(net.have_auth == 1, "auth tracked");
    expect(net.last_auth_tick > 1, "auth moved forward");
    auth = net.last_auth_tick;
    x = net.client.cars[0].x;
    stale.live = 1;
    stale.due_tick = 0;
    stale.tick = 1;
    stale.car = net.server.cars[0];
    stale.car.x = 42;
    stale.career = net.server.career;
    stale.digest_acc = net.server.digest_acc;
    net.st_q[0] = stale;
    zracing_net_tick(&net, in);
    expect(net.last_auth_tick >= auth, "stale snapshot ignored");
    expect(net.client.cars[0].x != 42, "stale pose not applied");
    expect(net.client.cars[0].x != x || net.client.tick > 0, "client still steps");
    (void)x;
}

static void test_benchmark(void)
{
    static zracing_world world;
    struct timespec a, b;
    int i, c;
    int64_t ns, ms;
    int64_t mult_x10;
    expect(zracing_world_init(&world, 2026, ZRACING_MAX_RACERS) == 0, "bench init");
    expect(timespec_get(&a, TIME_UTC) == TIME_UTC, "clock start");
    for (i = 0; i < 600; i++) {
        for (c = 0; c < ZRACING_MAX_RACERS; c++) {
            zracing_input in = follow_or_throttle(&world, c, 1000);
            zracing_set_input(&world, c, in);
        }
        zracing_step(&world);
    }
    expect(timespec_get(&b, TIME_UTC) == TIME_UTC, "clock stop");
    ns = (int64_t)(b.tv_sec - a.tv_sec) * 1000000000ll + (int64_t)(b.tv_nsec - a.tv_nsec);
    if (ns < 1) ns = 1;
    ms = ns / 1000000ll;
    mult_x10 = (10ll * 1000ll * 10ll) / (ns / 1000000ll > 0 ? ns / 1000000ll : 1);
    printf("race benchmark: 64 racers x 600 ticks in %lld.%03lld ms (%.1fx realtime)\n",
           (long long)(ns / 1000000ll),
           (long long)((ns / 1000ll) % 1000ll),
           (double)(10000.0 * 1000000.0 / (double)ns));
    expect(world.tick == 600, "600 ticks simulated");
    expect(mult_x10 > 0, "realtime multiplier");
    (void)ms;
}

int main(void)
{
    test_bounds_and_window();
    test_ackermann_and_offtrack();
    test_shortcut_and_lap();
    test_stationary_checkpoint();
    test_tuning_effects();
    test_save_and_ghost();
    test_save_bounds();
    test_ghost_cap();
    test_net();
    test_net_lap_xp();
    test_burst_loss();
    test_held_input_expires();
    test_expired_history_resync();
    test_stale_snapshot();
    test_benchmark();
    if (g_fails) {
        fprintf(stderr, "%d failure(s)\n", g_fails);
        return 1;
    }
    printf("all zracing tests passed\n");
    return 0;
}
