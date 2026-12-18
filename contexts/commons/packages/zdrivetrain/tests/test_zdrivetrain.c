/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zdrivetrain/zdrivetrain.h"
#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

static const double rad = 0.10471975511965977;

static struct zd_input command(void)
{
    return (struct zd_input){.dt = .005, .gear = 1, .throttle = 1,
        .engagement = 1, .grip_l = 5000, .grip_r = 5000};
}

static struct zd_result run(struct zd_config c, struct zd_input u, struct zd_state *s)
{
    struct zd_result r;
    assert(zd_step(&c, &u, s, &r));
    assert(zd_balanced(&r, 1e-8));
    assert(r.loss >= -1e-9);
    assert(fabs(r.work - r.loss - r.energy_change) < 1e-8);
    return r;
}

static void differential(void)
{
    double ice = .1 * 4000 * .25, dry = .9 * 4000 * .25;
    struct zd_split t;
    assert(zd_distribute(ZD_OPEN, 3, 1000, ice, dry, &t));
    assert(t.left == ice && t.right == ice);
    assert(zd_distribute(ZD_LSD, 3, 1000, ice, dry, &t));
    assert(t.left == ice && t.right == 3 * ice);
    assert(fabs(t.left + t.right - 4 * ice) < 1e-12);
    assert(zd_distribute(ZD_LSD, 3, -350, dry, ice, &t));
    assert(t.left == -250 && t.right == -100);
    assert(zd_distribute(ZD_LSD, 3, 500, dry, 0, &t));
    assert(t.left == 0 && t.right == 0);
    struct zd_config c = zd_default();
    struct zd_input u = command();
    u.grip_l = ice;
    u.grip_r = dry;
    struct zd_state s = {3500, 20, 10};
    struct zd_result r = run(c, u, &s);
    assert(r.drive.left == r.drive.right);
    c.mode = ZD_LSD;
    s = (struct zd_state){3500, 20, 10};
    r = run(c, u, &s);
    assert(fabs(r.drive.left + r.drive.right - 400) < 1e-12);
    assert(s.left >= s.right);
    c.mode = ZD_LOCKED;
    run(c, u, &s);
    assert(s.left == s.right);
    u.gear = 0;
    u.road_l = -10;
    u.road_r = 10;
    s = (struct zd_state){0};
    r = run(c, u, &s);
    assert(r.loss == 0 && s.left == 0 && s.right == 0);
}

static void locked_grip(int gear, double left, double right, double engagement)
{
    struct zd_config c = zd_default();
    c.mode = ZD_LOCKED;
    struct zd_input u = command();
    u.gear = gear;
    u.grip_l = left;
    u.grip_r = right;
    u.engagement = engagement;
    struct zd_state s = {.rpm = c.peak};
    struct zd_result r = run(c, u, &s);
    assert(s.left == s.right);
    assert(fabs(r.drive.left) <= left && fabs(r.drive.right) <= right);
    double requested = r.ratio * c.efficiency * c.capacity * engagement;
    double delivered = copysign(fmin(fabs(requested), left + right), requested);
    assert(fabs(r.drive.left + r.drive.right - delivered) < 1e-12);
    assert(fabs(fmin(fabs(r.drive.left), fabs(r.drive.right)) - fmin(left, right)) < 1e-12);

    /* From rest, with no road or brake torque, remove the spool reaction. */
    double iw = c.wheel_i + .5 * c.shaft_i;
    assert(fabs(s.left * iw / u.dt - r.spool - r.drive.left) < 1e-12);
    assert(fabs(s.right * iw / u.dt + r.spool - r.drive.right) < 1e-12);
}

static void shifts(void)
{
    struct zd_config c = zd_default();
    struct zd_input u = command();
    struct zd_state s = {3500, 20, 20};
    double previous = 0;
    for (int gear = 1; gear <= 3; ++gear) {
        u.gear = gear;
        double ratio = c.forward[gear - 1];
        u.engagement = 0;
        double before = s.left;
        struct zd_result r = run(c, u, &s);
        assert(s.left == before && s.right == before);
        assert(r.reflected == c.engine_i * ratio * ratio + c.shaft_i);
        u.engagement = .2;
        r = run(c, u, &s);
        assert(fabs(r.clutch - .2 * c.capacity) < 1e-12);
        assert(fabs((r.drive.left + r.drive.right) / ratio
                    - .2 * c.capacity * c.efficiency) < 1e-12);
        u.engagement = 1;
        u.throttle = 0;
        for (int i = 0; i < 50; ++i) r = run(c, u, &s);
        assert(fabs(s.rpm * rad - ratio * s.left) < 1e-10);
        if (gear > 1) assert(s.rpm < previous);
        previous = s.rpm;
        u.throttle = 1;
    }
    u.gear = -1;
    s = (struct zd_state){2000, 0, 0};
    struct zd_result r = run(c, u, &s);
    assert(r.drive.left < 0 && s.left < 0 && r.ratio == c.reverse);
}

static uint64_t limiter(void)
{
    struct zd_config c = zd_default();
    struct zd_input u = command();
    u.gear = 0;
    struct zd_state s = {0};
    assert(run(c, u, &s).engine > 0);
    s.rpm = c.peak;
    assert(run(c, u, &s).engine == c.torque);
    bool cut = false;
    for (int i = 0; i < 1000; ++i) {
        struct zd_result r = run(c, u, &s);
        assert(s.rpm <= c.redline && r.clutch == 0);
        if (r.engine < 0) cut = true;
    }
    assert(cut);
    u.throttle = 0;
    assert(run(c, u, &s).engine < 0);
    u.rolling_speed = 100;
    u.brake = 1e6;
    s.left = 100;
    s.right = 75;
    struct zd_result r = run(c, u, &s);
    assert(r.brakes.left > 0 && r.brakes.left < u.brake);
    assert(s.left == 85 && r.brakes.right == 0 && s.right == 75);
    u.rolling_speed = -100;
    s.right = -100;
    run(c, u, &s);
    assert(s.left == 0 && s.right == -85);
    u.rolling_speed = 0;
    run(c, u, &s);
    assert(s.left == 0 && s.right == 0);
    return zd_digest(&s);
}

static void guards(void)
{
    struct zd_config c = zd_default();
    struct zd_input u = command();
    struct zd_state s = {2000, 1, 2};
    struct zd_result r = {.engine = 42};
    uint64_t hash = zd_digest(&s);
    assert(!zd_step(NULL, &u, &s, &r));
    assert(!zd_step(&c, NULL, &s, &r));
    assert(!zd_step(&c, &u, NULL, &r));
    assert(!zd_step(&c, &u, &s, NULL));
    assert(!zd_step(&c, &u, (void *)&r, &r));
    assert(!zd_distribute(ZD_OPEN, 1, 100, 10, 10, NULL));
    assert(!zd_distribute(ZD_LSD, NAN, 100, 10, 10, &r.drive));
    assert(!zd_distribute(ZD_LSD, 3, DBL_MAX, 10, 10, &r.drive));
    assert(!zd_digest(NULL));
    assert(zd_digest(&s) != zd_digest(&(struct zd_state){2000, 2, 1}));
    assert(!zd_digest(&(struct zd_state){NAN, 2, 1}));
#define REJECT(field, value) do { \
    field = (value); \
    assert(!zd_step(&c, &u, &s, &r)); \
    c = zd_default(); \
    u = command(); \
} while (0)
    REJECT(c.engine_i, 0);
    REJECT(c.wheel_i, 0);
    REJECT(c.shaft_i, 0);
    REJECT(c.capacity, 0);
    REJECT(c.count, ZD_GEARS + 1);
    REJECT(c.forward[0], 0);
    REJECT(c.reverse, 0);
    REJECT(u.gear, 6);
    REJECT(u.gear, -2);
    REJECT(u.dt, 0);
    REJECT(u.dt, NAN);
    REJECT(u.road_l, DBL_MAX);
#undef REJECT
    assert(zd_digest(&s) == hash && r.engine == 42);
}

static uint64_t coupled(void)
{
    struct zd_config c = zd_default();
    struct zd_input u = command();
    u.gear = 3;
    u.dt = .001;
    double g = c.forward[2];
    struct zd_state s = {3000, 3000 * rad / g, 3000 * rad / g};
    for (int i = 0; i < 200; ++i) {
        u.throttle = i < 100 ? .5 : 0;
        struct zd_result r = run(c, u, &s);
        assert(fabs(s.rpm * rad - g * s.left) < 1e-10);
        assert((i < 100 && r.clutch > 0) || (i >= 100 && r.clutch < 0));
        assert(fabs(r.clutch) < c.capacity);
        r.energy_change += 1;
        assert(!zd_balanced(&r, 1e-8));
    }
    return zd_digest(&s);
}

int main(void)
{
    differential();
    double ice = .1 * 4000 * .25, dry = .9 * 4000 * .25;
    locked_grip(1, ice, dry, 1);
    locked_grip(1, ice, dry, .1);
    locked_grip(-1, dry, ice, 1);
    shifts();
    guards();
    uint64_t digest = limiter() ^ coupled();
    assert(digest && digest == (limiter() ^ coupled()));
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
