/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zsportsaero/zsportsaero.h"
#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

static const zsa_air standard = {.gravity=9.80665, .density=-1};
static uint64_t digest = UINT64_C(14695981039346656037);

static void record(double x)
{
    digest ^= (uint64_t)llround(x*1e6);
    digest *= UINT64_C(1099511628211);
}

static zsa_state step(zsa_ball b, zsa_air a, zsa_state s, double dt)
{
    zsa_state next;
    assert(zsa_step(&b, &a, &s, dt, &next));
    return next;
}

static zsa_state crossing(zsa_ball b, zsa_air a, zsa_state s, bool apex)
{
    double lo = 0, hi = 0.01;
    for (int i = 0; i < 48; ++i) {
        double mid = (lo+hi)/2;
        zsa_state m = step(b, a, s, mid);
        if ((apex ? m.velocity.z : m.position.z) > 0) lo = mid;
        else hi = mid;
    }
    return step(b, a, s, hi);
}

static zsa_vec flight(zsa_ball b, zsa_air a, zsa_state s)
{
    double height = 0;
    for (int i = 0; i < 3000; ++i) {
        zsa_state next = step(b, a, s, 0.01);
        if (s.velocity.z > 0 && next.velocity.z <= 0)
            height = crossing(b, a, s, true).position.z;
        if (next.position.z <= 0) {
            zsa_vec p = crossing(b, a, s, false).position;
            record(p.x);
            record(p.y);
            record(height);
            return (zsa_vec){p.x, p.y, height};
        }
        s = next;
    }
    assert(false);
    return (zsa_vec){0};
}

static void analytic(zsa_ball b)
{
    double v = 35, angle = 0.57, vz = v*sin(angle);
    zsa_air a = standard;
    a.density = 0;
    zsa_state s = {.velocity={v*cos(angle), 0, vz}};
    zsa_vec result = flight(b, a, s);
    assert(fabs(result.x-v*v*sin(2*angle)/a.gravity) < 1e-10);
    assert(fabs(result.z-vz*vz/(2*a.gravity)) < 1e-10);
    a.density = 1.225;
    b.cd_low_re = b.cd_high_re = 0.45;
    s = (zsa_state){.position={0, 0, 5000}};
    for (int i = 0; i < 6000; ++i) s = step(b, a, s, 0.01);
    double area = 3.141592653589793*b.radius*b.radius;
    double vt = sqrt(2*b.mass*a.gravity/(a.density*0.45*area));
    assert(fabs(s.velocity.z+vt) < 1e-4);
    record(s.velocity.z);
}

static void spin(zsa_ball b)
{
    zsa_state s = {.velocity={65, 0, 13}};
    zsa_vec plain = flight(b, standard, s);
    s.omega.y = -260;
    zsa_vec drive = flight(b, standard, s);
    assert(drive.x > plain.x && drive.z > plain.z);
    zsa_state next = step(b, standard, s, 0.01);
    assert(next.omega.y > -260 && next.omega.y < 0);
    s.omega = (zsa_vec){0, 0, 150};
    zsa_vec left = flight(b, standard, s);
    s.omega.z = -150;
    zsa_vec right = flight(b, standard, s);
    assert(left.y > 0 && right.y < 0 && fabs(left.y+right.y) < 1e-10);
    zsa_air a = {.density=1.225};
    s = (zsa_state){.velocity={10,0,0}, .omega={100,1e-10,0}};
    assert(fabs(step(b,a,s,0.01).velocity.z) < 1e-12);
}

static double measured_drag(zsa_ball b, double re)
{
    zsa_air a = {.density=1.225};
    double speed = re*1.81e-5/(2*b.radius*a.density);
    zsa_state s = {.velocity={speed,0,0}};
    double decel = (speed-step(b,a,s,1e-6).velocity.x)/1e-6;
    double area = 3.141592653589793*b.radius*b.radius;
    return 2*b.mass*decel/(area*a.density*speed*speed);
}

static void atmosphere(void)
{
    zsa_air high = standard, shear = standard;
    high.elevation = 3000;
    shear.shear.y = 0.2;
    zsa_state s = {.position={0, 0, 10}, .velocity={40, 0, 0}};
    for (int i = ZSA_GOLF; i <= ZSA_BASKETBALL; ++i) {
        zsa_ball b;
        assert(zsa_preset((zsa_sport)i, &b));
        zsa_state base = step(b, standard, s, 0.01);
        assert(step(b, high, s, 0.01).velocity.x > base.velocity.x);
        assert(step(b, shear, s, 0.01).velocity.y > 0);
        double mid = measured_drag(b, b.critical_re);
        assert(fabs(mid-0.5*(b.cd_low_re+b.cd_high_re)) < 1e-5);
        assert(measured_drag(b, b.critical_re/2) > mid);
        assert(measured_drag(b, b.critical_re*2) < mid);
        record(base.velocity.x);
    }
}

static double square(zsa_vec v)
{
    return v.x*v.x + v.y*v.y + v.z*v.z;
}

static double energy(zsa_ball b, zsa_state s)
{
    return 0.5*b.mass*(square(s.velocity)+b.inertia_factor*b.radius*b.radius*square(s.omega));
}

static void impact(zsa_ball b)
{
    zsa_state s = {.velocity={12, 0, -8}, .omega={0, -500, 20}}, back, top;
    zsa_turf t = {0.65, 0, 0.8};
    assert(zsa_bounce(&b, &t, &s, &back));
    assert(energy(b, back) <= energy(b, s));
    assert(fabs(back.velocity.x-b.radius*back.omega.y) < 1e-12);
    assert(fabs(back.velocity.z-5.2) < 1e-12);
    s.omega.y = 700;
    assert(zsa_bounce(&b, &t, &s, &top));
    assert(energy(b, top) <= energy(b, s));
    assert(back.velocity.x < s.velocity.x && top.velocity.x > s.velocity.x);
    record(back.velocity.x);
    record(top.velocity.x);
    t.tangent = 0.4;
    assert(zsa_bounce(&b, &t, &s, &top));
    assert(fabs(top.velocity.x-b.radius*top.omega.y+
                t.tangent*(s.velocity.x-b.radius*s.omega.y)) < 1e-12);
    t.friction = 0.01;
    assert(zsa_bounce(&b, &t, &s, &top));
    assert(fabs(top.velocity.x-12-0.01*13.2) < 1e-12);
}

static void guards(zsa_ball b)
{
    zsa_state s = {.velocity={1, 2, -3}}, out = {.position={42, 0, 0}};
    zsa_turf t = {0.5, 0, 0.3};
    assert(!zsa_preset((zsa_sport)20, &b));
    assert(!zsa_preset(ZSA_GOLF, NULL));
    assert(!zsa_step(NULL, &standard, &s, 0.01, &out));
    assert(!zsa_step(&b, &standard, &s, 0.01, &s));
    assert(!zsa_step(&b, &standard, &s, NAN, &out));
    assert(!zsa_step(&b, &standard, &s, DBL_MAX, &out));
    assert(!zsa_bounce(&b, NULL, &s, &out));
    assert(!zsa_bounce(&b, &t, &s, &s));
    s.omega.z = NAN;
    assert(!zsa_bounce(&b, &t, &s, &out));
    s.omega.z = DBL_MAX;
    assert(!zsa_step(&b, &standard, &s, 0.01, &out));
    assert(!zsa_bounce(&b, &t, &s, &out));
    assert(out.position.x == 42);
}

int main(void)
{
    zsa_ball b;
    assert(zsa_preset(ZSA_GOLF, &b));
    analytic(b);
    spin(b);
    atmosphere();
    impact(b);
    guards(b);
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
