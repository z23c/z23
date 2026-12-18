/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zmechanism/zmechanism.h"
#include <string.h>
#include <time.h>

#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

static int failures;
static uint64_t digest = UINT64_C(14695981039346656037);
static const double pi = 3.14159265358979323846;

static void check(bool ok, int line) {
    if (!ok) {
        fprintf(stderr, "failure at line %d\n", line);
        ++failures;
    }
}
#define CHECK(expr) check((expr), __LINE__)

static void record(double value) {
    char buf[48];
    int n = snprintf(buf, sizeof buf, "%.12g\n", value);
    CHECK(n > 0 && (size_t)n < sizeof buf);
    for (int i = 0; i < n && i < (int)sizeof buf; ++i) {
        digest ^= (unsigned char)buf[i];
        digest *= UINT64_C(1099511628211);
    }
}

static void gears(void) {
    zmec_gear_stage stages[] = {{10,30,.95,.024}, {10,40,.95,.004}, {10,20,.95,.01}};
    zmec_train t;
    CHECK(zmec_gear_train_eval(stages, 3, 1, 1, 5, &t));
    double eta = .95 * .95 * .95;
    CHECK(t.ratio == 24 && t.eta == eta);
    CHECK(t.speed_rad_s == 1.0/24 && t.torque_nm == 24 * eta);
    CHECK(t.reflected_kg_m2 == 5 / (576 * eta));
    CHECK(fabs(t.backlash_rad - .015) < 1e-16);
    record(t.torque_nm);
    record(t.speed_rad_s);
    record(t.reflected_kg_m2);

    zmec_backlash b;
    CHECK(zmec_gear_step_backlash(.015, .015, -.001, &b));
    CHECK(b.motion_rad == 0 && fabs(b.gap_rad - .014) < 1e-16);
    CHECK(zmec_gear_step_backlash(.015, b.gap_rad, -.02, &b));
    CHECK(b.gap_rad == 0 && fabs(b.motion_rad + .006) < 1e-16);
    record(b.motion_rad);
    CHECK(zmec_gear_step_backlash(0, 0, .5, &b));
    CHECK(b.motion_rad == .5);
    CHECK(!zmec_gear_step_backlash(.01, .02, 0, &b));
    CHECK(!b.gap_rad && !b.motion_rad);
    stages[2].eta = NAN;
    CHECK(!zmec_gear_train_eval(stages, 3, 1, 1, 5, &t));
    CHECK(!t.ratio && !t.eta && !t.speed_rad_s && !t.torque_nm);
    CHECK(!t.reflected_kg_m2 && !t.backlash_rad);
    stages[2].eta = 1.01;
    CHECK(!zmec_gear_train_eval(stages, 3, 1, 1, 5, &t));
    stages[0].teeth_in = 0;
    CHECK(!zmec_gear_train_eval(stages, 1, 1, 1, 5, &t));
    CHECK(!zmec_gear_train_eval(NULL, 0, 1, 1, 5, &t));
}

static void elasticity(void) {
    zmec_shaft s;
    CHECK(zmec_shaft_torsion(77e9, .02, .5, 50, &s));
    double polar = pi * 1e-8 / 2;
    CHECK(fabs(s.twist_rad - 25 / (77e9 * polar)) < 1e-14);
    CHECK(fabs(s.stress_pa - .5 / polar) < 1e-10);
    record(s.twist_rad);
    record(s.stress_pa);
    CHECK(!zmec_shaft_torsion(77e9, 0, .5, 50, &s));
    CHECK(!s.polar_m4 && !s.stiffness_nm_rad && !s.twist_rad && !s.stress_pa);
    CHECK(!zmec_shaft_torsion(DBL_MAX, 1, 1, 1, &s));
    CHECK(!zmec_shaft_torsion(1, 1, -1, 1, &s));

    zmec_spring k = {10, 2, 0, -1, 1, .5};
    zmec_response r;
    CHECK(zmec_spring_damper_force(k, .5, 2, &r));
    CHECK(!r.contact && r.force == -9);
    CHECK(zmec_spring_damper_force(k, 1.5, 2, &r));
    CHECK(r.contact && r.position == 1 && r.velocity == -1 && r.force == -8);
    record(r.force);
    CHECK(zmec_spring_damper_force(k, -1, -4, &r));
    CHECK(r.contact && r.velocity == 2 && r.force == 6);
    CHECK(zmec_spring_damper_force(k, -1, 4, &r));
    CHECK(r.velocity == 4);
    k.restitution = -1;
    CHECK(!zmec_spring_damper_force(k, 1, 2, &r));
    CHECK(!r.contact && !r.position && !r.velocity && !r.force);
}

static void sweep(zmec_links l, int branch) {
    for (int i = 0; i <= 3600; ++i) {
        double t = i * pi / 1800;
        zmec_pose p;
        CHECK(zmec_fourbar_solve(l, t, branch, &p));
        double x = cos(t) + 3.5*cos(p.theta3_rad) - 4 - 3*cos(p.theta4_rad);
        double y = sin(t) + 3.5*sin(p.theta3_rad) - 3*sin(p.theta4_rad);
        CHECK(hypot(x, y) < 1e-12);
        CHECK(fabs(cos(p.mu_rad) - cos(p.theta3_rad - p.theta4_rad)) < 1e-14);
        CHECK(branch * sin(p.theta3_rad - atan2(-sin(t), 4-cos(t))) > 0);
        record(p.theta3_rad);
        record(p.theta4_rad);
        record(p.mu_rad);
    }
}

static void linkage(void) {
    zmec_links l = {4,1,3.5,3};
    zmec_class k;
    CHECK(zmec_fourbar_grashof(l, &k) && k == ZMEC_CRANK_ROCKER);
    sweep(l, 1);
    sweep(l, -1);
    CHECK(zmec_fourbar_grashof((zmec_links){1,4,3.5,3}, &k) && k == ZMEC_DOUBLE_CRANK);
    CHECK(zmec_fourbar_grashof((zmec_links){4,3.5,1,3}, &k) && k == ZMEC_DOUBLE_ROCKER);
    CHECK(zmec_fourbar_grashof((zmec_links){4,2,3,3}, &k) && k == ZMEC_CHANGE_POINT);
    l = (zmec_links){4,3,2,2};
    CHECK(zmec_fourbar_grashof(l, &k) && k == ZMEC_NON_GRASHOF);
    zmec_pose p;
    CHECK(zmec_fourbar_solve(l, 0, 1, &p));
    CHECK(!zmec_fourbar_solve(l, pi, 1, &p));
    CHECK(!p.theta3_rad && !p.theta4_rad && !p.mu_rad);
    CHECK(!zmec_fourbar_solve(l, NAN, 1, &p));
    CHECK(!zmec_fourbar_solve(l, 0, 0, &p));
    CHECK(!zmec_fourbar_grashof((zmec_links){7,1,2,3}, &k) && k == ZMEC_INVALID);
    CHECK(!zmec_fourbar_solve((zmec_links){1,1,2,2}, 0, 1, &p));
    CHECK(zmec_fourbar_solve((zmec_links){4,2,3,1}, 0, 1, &p));
    CHECK(p.theta3_rad == 0 && p.theta4_rad == 0 && p.mu_rad == 0);
    CHECK(!zmec_fourbar_solve((zmec_links){1e20,1,1e20,1}, pi/2, 1, &p));
    CHECK(!p.theta3_rad && !p.theta4_rad && !p.mu_rad);
}

static void belt(void) {
    zmec_pulley b;
    CHECK(zmec_pulley_eval(.1,.2,.5,.3,100,1,10,&b));
    CHECK(!b.slip && b.ratio == 2 && b.speed_rad_s == 5);
    CHECK(fabs(b.wrap_rad - (pi - 2*asin(.2))) < 1e-14);
    CHECK(fabs(b.max_tension_ratio - exp(.3*b.wrap_rad)) < 1e-14);
    CHECK(fabs(b.max_torque_nm - 10*(b.max_tension_ratio - 1)) < 1e-13);
    double limit = b.max_torque_nm;
    record(limit);
    CHECK(zmec_pulley_eval(.1,.2,.5,.3,100,limit,10,&b) && !b.slip);
    CHECK(zmec_pulley_eval(.1,.2,.5,.3,100,-nextafter(limit, INFINITY),10,&b) && b.slip);
    CHECK(zmec_pulley_eval(1,nextafter(1,0),2,.3,100,1,10,&b));
    CHECK(!zmec_pulley_eval(1,1,2,.3,100,1,10,&b));
    CHECK(!zmec_pulley_eval(.1,.2,.25,.3,100,1,10,&b));
    CHECK(!b.slip && !b.ratio && !b.wrap_rad && !b.max_tension_ratio);
    CHECK(!b.max_torque_nm && !b.speed_rad_s);
    CHECK(!zmec_pulley_eval(.1,.2,.5,NAN,100,1,10,&b));
    CHECK(!zmec_pulley_eval(.1,.2,.5,.3,-1,1,10,&b));
    CHECK(!zmec_pulley_eval(.1,.2,.5,.3,100,1,10,NULL));
}

static void pendulums(void) {
    zmech_model m = {.count=1, .gravity={0,-9.81,0},
        .link={{.parent=-1, .axis={0,0,1}, .com={0,-1.3,0}, .mass=2}}};
    zmech_state s = {0};
    zmech_workspace w = {0};
    for (int i = -30; i <= 30; ++i) {
        double angle = i*.1;
        s.joint[0].q[0] = angle;
        CHECK(zmech_aba_forward_dynamics(&m, &s, &w));
        CHECK(fabs(w.body[0].qdd.x[0] + 9.81/1.3*sin(angle)) < 1e-12);
    }
    s.joint[0].q[0] = 1e-7;
    double quarter = 0;
    for (int i = 0; i < 700; ++i) {
        double before = s.joint[0].q[0];
        CHECK(zmech_aba_step(&m, &s, &w, .001, ZMECH_RK4));
        if (s.joint[0].q[0] <= 0) {
            quarter = .001*(i + before/(before-s.joint[0].q[0]));
            break;
        }
    }
    CHECK(fabs(pi/(2*quarter) - sqrt(9.81/1.3)) < 1e-8);
    s = (zmech_state){0};
    m.count = 2;
    m.link[1] = (zmech_link){.parent=0, .axis={0,0,1}, .offset={0,-1.3,0},
                             .com={0,-.8,0}, .mass=1};
    CHECK(zmech_aba_composite(&m, &s, &w));
    CHECK(fabs(w.body[0].inertia.m[2][2] - (2*1.3*1.3+2.1*2.1)) < 1e-12);
    s.joint[0].q[0] = 1.1;
    s.joint[1].q[0] = -.7;
    double initial, energy, peak = 0;
    CHECK(zmech_aba_energy(&m, &s, &w, &initial));
    CHECK(fabs(initial + 9.81*(3*1.3*cos(1.1)+.8*cos(.4))) < 1e-12);
    for (int i = 0; i < 10000; ++i) {
        CHECK(zmech_aba_step(&m, &s, &w, .001, ZMECH_RK4));
        CHECK(zmech_aba_energy(&m, &s, &w, &energy));
        peak = fmax(peak, fabs((energy-initial)/initial));
    }
    printf("Double pendulum peak relative energy error %.12g\n", peak);
    CHECK(peak < 1e-4);
}

static void floating(void) {
    zmech_model m = {.count=1, .gravity={0,-9.81,0}};
    zmech_workspace w = {0};
    zmech_state s = {0};
    s.joint[0].q[0] = 1;
    m.link[0] = (zmech_link){.parent=-1, .kind=ZMECH_FREE, .mass=2,
        .principal={1,2,2}, .com={1,0,0}, .effort={{0,0,0,0,2,0}}};
    CHECK(zmech_aba_forward_dynamics(&m, &s, &w));
    CHECK(fabs(w.body[0].qdd.x[2]+1) < 1e-12);
    CHECK(fabs(w.body[0].qdd.x[4]+7.81) < 1e-12);
    m.link[0].effort = (zmech_vec){0};
    CHECK(zmech_aba_step(&m, &s, &w, .1, ZMECH_RK4));
    CHECK(fabs(s.joint[0].q[5]+.04905) < 1e-12);
    m.link[0].kind = ZMECH_SPHERICAL;
    CHECK(zmech_aba_forward_dynamics(&m, &s, &w));
    CHECK(fabs(w.body[0].qdd.x[2]+9.81/2) < 1e-12);
    m.link[0].kind = ZMECH_PRISMATIC;
    m.link[0].axis[1] = 1;
    s = (zmech_state){0};
    CHECK(zmech_aba_step(&m, &s, &w, .1, ZMECH_SEMI_IMPLICIT));
    CHECK(fabs(s.joint[0].q[0]+.0981) < 1e-12);
    m.link[0].parent = 0;
    CHECK(!zmech_aba_step(&m, &s, &w, .1, ZMECH_RK4));
    CHECK(fabs(s.joint[0].q[0]+.0981) < 1e-12);
    m.link[0] = (zmech_link){.parent=-1, .mass=1, .axis={1,0,0}};
    CHECK(!zmech_aba_forward_dynamics(&m, &s, &w));
    m.count = 33;
    CHECK(!zmech_aba_forward_dynamics(&m, &s, &w));
}

static void fork_inertia(void) {
    zmech_model m = {.count=3};
    zmech_state s = {0};
    zmech_workspace w = {0};
    for (int i = 0; i < 3; ++i) {
        m.link[i] = (zmech_link){.parent=i ? 0 : -1, .mass=i+1,
            .axis={0,0,1}, .offset={i,0,0}, .principal={1,1,1}};
    }
    CHECK(zmech_aba_composite(&m, &s, &w));
    CHECK(w.body[0].inertia.m[2][2] == 3 + 2 + 3*4);
    CHECK(w.body[0].inertia.m[4][4] == 6);
    m.link[0].effort.x[0] = 15;
    CHECK(zmech_aba_forward_dynamics(&m, &s, &w));
    CHECK(w.body[0].qdd.x[0] == 1);
    CHECK(w.body[1].qdd.x[0] == -1 && w.body[2].qdd.x[0] == -1);
}

static void tree(void) {
    zmech_model m = {.count=16};
    zmech_workspace w = {0};
    zmech_state s = {0};
    for (int i = 0; i < m.count; ++i) {
        m.link[i] = (zmech_link){.parent=i ? (i-1)/2 : -1, .mass=1,
            .kind=i%4 ? ZMECH_REVOLUTE : ZMECH_PRISMATIC, .offset={.2,.1,.3},
            .com={.1,.05,.1}, .principal={.1,.12,.14}};
        m.link[i].axis[i%3] = 1;
    }
    for (int i = 0; i < 100; ++i)
        CHECK(zmech_aba_step(&m, &s, &w, .001, ZMECH_RK4));
    for (int i = 0; i < m.count; ++i) {
        CHECK(s.joint[i].q[0] == 0 && s.joint[i].speed.x[0] == 0);
        s.joint[i].q[0] = .07*i;
        s.joint[i].speed.x[0] = .2-.03*i;
    }
    m.gravity[2] = -9.81;
    CHECK(zmech_aba_forward_dynamics(&m, &s, &w));
    zmech_vec expected[16];
    for (int i = 0; i < m.count; ++i) {
        expected[i] = w.body[i].qdd;
        CHECK(isfinite(expected[i].x[0]));
    }
    const int runs = 2000;
#ifdef ZMECH_BENCHMARK
    clock_t start = clock();
#endif
    for (int n = 0; n < runs; ++n) {
        CHECK(zmech_aba_forward_dynamics(&m, &s, &w));
        for (int i = 0; i < m.count; ++i)
            CHECK(!memcmp(expected[i].x, w.body[i].qdd.x, sizeof expected[i].x));
    }
#ifdef ZMECH_BENCHMARK
    double ms = 1000.0*(clock()-start)/CLOCKS_PER_SEC/runs;
    printf("16-link mean CPU time %.6g ms\n", ms);
    CHECK(ms > 0 && ms < .05);
#endif
}

int main(void) {
    gears();
    elasticity();
    linkage();
    belt();
    pendulums();
    floating();
    fork_inertia();
    tree();
    if (failures) return 1;
    printf("FNV-1a-64 %016" PRIx64 "\n", digest);
    return 0;
}
