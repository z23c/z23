// SPDX-License-Identifier: Apache-2.0
#include <zbowl/zbowl.h>
#include <assert.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

static const zb_vec zero = {0};
static const zb_spec uniform = {.radius = 0.108, .density = 1150};
static const zb_spec core = {
    .radius = 0.108, .density = 1150, .axes = {0.065, 0.045, 0.035}, .core_density = 2900};

static void sphere(void)
{
    zb_ball b;
    assert(zbowl_build(&uniform, &b));
    double r = uniform.radius, pi = acos(-1);
    double m = 4 * pi * r * r * r * uniform.density / 3, moment = 0.4 * m * r * r;
    assert(fabs(m - b.mass) < 1e-12 && b.differential == 0);
    for (int i = 0; i < 3; ++i)
        assert(fabs(b.principal[i] - moment) < 1e-12);
    zb_spec s = uniform;
    s.count = 1;
    s.holes[0] = (zb_hole){{0.025, 0.06, 0}, {0, 1, 0}, 0.012, 0.065, 1150};
    assert(zbowl_build(&s, &b));
    double removed = pi * 0.012 * 0.012 * 0.065 * 1150;
    assert(fabs(b.mass - (m - removed)) < 1e-12);
    assert(fabs(b.com.y + removed * 0.06 / b.mass) < 1e-12);
    double reduced = removed * m / b.mass;
    assert(fabs(b.inertia.a[0][1] - reduced * 0.025 * 0.06) < 1e-12);
    assert(fabs(b.inertia.a[1][1] -
                (moment - removed * 0.012 * 0.012 / 2 - reduced * 0.025 * 0.025)) < 1e-12);
    s.count = 3;
    s.holes[1] = (zb_hole){{-0.03, 0.07, 0.016}, {0, 1, 0}, 0.01, 0.05, 1150};
    s.holes[2] = (zb_hole){{-0.03, 0.07, -0.016}, {0, 1, 0}, 0.01, 0.05, 1150};
    assert(zbowl_build(&s, &b));
    assert(b.com.y < 0 && b.differential > 0 && b.intermediate > 0);
    double trace = 0;
    for (int i = 0; i < 3; ++i)
        trace += b.principal[i] - b.inertia.a[i][i];
    assert(fabs(trace) < 1e-12);
    s.holes[2] = s.holes[1];
    assert(!zbowl_build(&s, &b));
}

static void conservation(const zb_ball *b)
{
    zb_state s = {.orientation.w = 1, .omega = {24, 17, -33}, .velocity = {1, 2, 3}};
    double energy = zbowl_energy(b, &s), momentum = zbowl_momentum(b, &s);
    double de = 0, dl = 0;
    for (int i = 0; i < 5000; ++i) {
        assert(zbowl_step(b, &s, NULL, zero, zero, 0.001));
        double e = zbowl_energy(b, &s), l = zbowl_momentum(b, &s);
        assert(fabs(e - energy) < 1e-9 && fabs(l - momentum) < 1e-9);
        de = fmax(de, fabs(e - energy));
        dl = fmax(dl, fabs(l - momentum));
    }
    assert(fabs(s.omega.x - 24) > 0.01 && fabs(s.position.z - 15) < 1e-10);
    printf("5 s peak errors %.3g J, %.3g kg m^2/s\n", de, dl);
}

static double total(const zb_lane *lane)
{
    double sum = 0;
    for (int j = 0; j < ZB_ROWS; ++j)
        for (int i = 0; i < ZB_BOARDS; ++i)
            sum += lane->film[j][i];
    return sum;
}

static double shot(const zb_ball *b, zb_pattern pattern, uint64_t *digest)
{
    zb_lane lane;
    assert(zbowl_pattern(&lane, pattern));
    double oil = total(&lane);
    double w = 350 * acos(-1) / 30 / sqrt(2);
    zb_state s = {.orientation.w = 1,
                  .omega = {w, 0, w},
                  .velocity = {0.32, 0, 7.4},
                  .position.y = b->radius};
    double widest = 0;
    assert(zbowl_slip(b, &s) > 5);
    int rolling = 0;
    for (int i = 0; s.position.z < 18.288; ++i) {
        assert(i < 4000 && zbowl_step(b, &s, &lane, zero, zero, 0.001));
        widest = fmax(widest, s.position.x);
        if (zbowl_slip(b, &s) < 0.05)
            ++rolling;
        else
            assert(rolling == 0);
    }
    assert(widest > 0 && s.velocity.x < 0 && rolling > 100);
    assert(s.absorbed > 0 && s.carried > 0 && total(&lane) < oil);
    assert(fabs(total(&lane) + s.absorbed + s.carried - oil) < 1e-9);
    double deposit = 0;
    for (int i = 0; i < ZB_BOARDS; ++i)
        deposit += lane.film[50][i];
    assert(deposit > 0);
    assert((b->differential > 0 && s.flare > 0.01) || (b->differential == 0 && s.flare == 0));
    *digest = zbowl_digest(&s);
    double boards = (widest - s.position.x) * 39 / 1.054;
    printf("%.5f boards, slip %.6f, flare %.6f, digest %016" PRIx64 "\n", boards, zbowl_slip(b, &s),
           s.flare, *digest);
    return boards;
}

static void lane_checks(const zb_ball *b)
{
    zb_lane lane;
    assert(zbowl_pattern(&lane, ZB_HOUSE_SHOT));
    assert(zbowl_oil(&lane, 0, 1) > 10 * zbowl_oil(&lane, 0.51, 1));
    assert(zbowl_pattern(&lane, ZB_FLAT_SPORT));
    assert(zbowl_oil(&lane, 0, 1) == zbowl_oil(&lane, 0.51, 1));
    assert(fabs(zbowl_mu(0) - 0.28) < 1e-15 && zbowl_mu(1) == 0.04);
    uint64_t d, replay;
    double short_hook = shot(b, ZB_SHORT_35FT, &d);
    assert(shot(b, ZB_SHORT_35FT, &replay) == short_hook && d == replay && d != 0);
    zb_state rest = {.orientation.w = 1};
    assert(zbowl_digest(&rest) == UINT64_C(0x3c2c8ae4c7155b58));
#ifdef ZBOWL_REFERENCE_REPLAY
    assert(d == UINT64_C(0xfe2ad7a9f91f924d));
#endif
    assert(shot(b, ZB_LONG_45FT, &d) < short_hook);
    zb_ball plain;
    assert(zbowl_build(&uniform, &plain));
    shot(&plain, ZB_SHORT_35FT, &d);
}

static void pins(const zb_ball *b)
{
    zb_pin p[10];
    zb_state s = {.orientation.w = 1, .position.z = 18.12, .velocity.z = 7};
    assert(zbowl_rack(p));
    assert(zbowl_impact(b, &s, p, 0.7, 0.001));
    assert(fabs(p[0].vz - s.velocity.z - 4.9) < 1e-12);
    for (int i = 0; i < 300; ++i)
        assert(zbowl_impact(b, &s, p, 0.7, 0.001));
    double z = b->mass * s.velocity.z, x = b->mass * s.velocity.x;
    for (int i = 0; i < 10; ++i) {
        z += 1.55 * p[i].vz;
        x += 1.55 * p[i].vx;
    }
    assert(fabs(z - b->mass * 7) < 1e-10 && fabs(x) < 1e-10);
    assert(p[4].vz > 0);
    p[9].vx = NAN;
    assert(!zbowl_impact(b, &s, p, 0.7, 0.001));
}

static void eccentric(void)
{
    zb_spec spec = core;
    spec.offset = (zb_vec){0.028, 0.013, 0.01};
    zb_ball b;
    assert(zbowl_build(&spec, &b));
    conservation(&b);
    zb_lane lane;
    assert(zbowl_pattern(&lane, ZB_FLAT_SPORT));
    zb_state s = {.orientation.w = 1, .position.z = 1};
    assert(zbowl_step(&b, &s, &lane, zero, zero, 0.001));
    assert(lane.film[3][18] < 1 && lane.film[3][20] == 1);
    lane.film[3][18] = NAN;
    uint64_t before = zbowl_digest(&s);
    assert(!zbowl_step(&b, &s, &lane, zero, zero, 0.001));
    assert(zbowl_digest(&s) == before);
}

static void forced(const zb_ball *b)
{
    zb_state s = {.orientation.w = 1};
    zb_vec force = {0, b->mass, 0}, torque = {b->inertia.a[0][0], 0, 0};
    assert(zbowl_step(b, &s, NULL, force, torque, 0.01));
    assert(fabs(s.velocity.y - 0.01) < 1e-12 && fabs(s.omega.x - 0.01) < 1e-12);
    assert(fabs(s.position.y - 0.00005) < 1e-12);
}

static void invalid(void)
{
    zb_ball b;
    zb_spec spec = uniform;
    spec.radius = 0;
    assert(!zbowl_build(&spec, &b));
    spec = uniform;
    spec.density = -1;
    assert(!zbowl_build(&spec, &b));
    spec = core;
    spec.axes.z = NAN;
    assert(!zbowl_build(&spec, &b));
    spec = uniform;
    spec.count = 1;
    spec.holes[0] = (zb_hole){{0}, {0, 1, 0}, 0.11, 0.01, 1150};
    assert(!zbowl_build(&spec, &b));
    assert(zbowl_build(&core, &b));
    zb_state s = {.orientation.w = 1};
    assert(!zbowl_step(&b, &s, NULL, zero, zero, INFINITY));
    b.mass = 0;
    assert(!zbowl_step(&b, &s, NULL, zero, zero, 0.001));
    b.mass = 6;
    b.inverse = (zb_tensor){0};
    assert(!zbowl_step(&b, &s, NULL, zero, zero, 0.001));
    assert(isnan(zbowl_mu(NAN)));
    s.omega.x = INFINITY;
    assert(zbowl_digest(&s) == 0);
}

int main(void)
{
    zb_ball b;
    assert(zbowl_build(&core, &b));
    assert(b.principal[0] < b.principal[1] && b.principal[1] < b.principal[2]);
    sphere();
    eccentric();
    forced(&b);
    conservation(&b);
    lane_checks(&b);
    pins(&b);
    invalid();
    return 0;
}
