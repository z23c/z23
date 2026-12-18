// SPDX-License-Identifier: Apache-2.0
#ifdef NDEBUG
#undef NDEBUG
#endif
#include <assert.h>
#include <math.h>
#include <stdio.h>
#include <zbowling/zbowling.h>

static void finite_body(const zbwl_body *p) {
    double q = p->quat[0] * p->quat[0];
    for (int i = 0; i < 3; i++) {
        assert(isfinite(p->pos[i]) && isfinite(p->vel[i]) && isfinite(p->omega[i]));
        q += p->quat[i + 1] * p->quat[i + 1];
    }
    assert(fabs(q - 1) < 1e-10);
}

static double slip(const zbwl_body *p) {
    return hypot(p->vel[0] + .109 * p->omega[2], p->vel[2] - .109 * p->omega[0]);
}

static double hook(zbwl_oil_pattern pattern, double x, double t) {
    zbwl_lane l;
    assert(zbwl_init(&l, pattern, ZBWL_DEFAULT_BALL));
    assert(zbwl_launch_ball(&l, x, 0, 8, 400, 45, 0));
    assert(zbwl_step(&l, t) && l.active);
    return l.ball.pos[0] - x;
}

static void oil(void) {
    zbwl_lane l;
    assert(zbwl_init(&l, ZBWL_OIL_HOUSE, ZBWL_DEFAULT_BALL));
    assert(zbwl_oil_at(&l, 0, 10) == 1 && zbwl_oil_at(&l, .4, 10) < .15);
    assert(zbwl_oil_at(&l, .27, 5) > zbwl_oil_at(&l, -.27, 5));
    double outside = hook(ZBWL_OIL_HOUSE, -.405, 1), center = hook(ZBWL_OIL_HOUSE, 0, 1);
    assert(outside > 3 * center && center > .05);
    double short_run = hook(ZBWL_OIL_SHORT, -.405, 1.25), long_run = hook(ZBWL_OIL_LONG, -.405, 1.25);
    assert(short_run > long_run + .1);
    // Start in the common heavy region and cross both pattern ends.
    assert(hook(ZBWL_OIL_SHORT, -.21, 2) > hook(ZBWL_OIL_LONG, -.21, 2) + .12);
    printf("Hook (m) outside %.3f center %.3f short %.3f long %.3f\n", outside, center, short_run,
           long_run);
    assert(zbwl_init(&l, ZBWL_OIL_SPORT_FLAT, ZBWL_DEFAULT_BALL));
    assert(zbwl_oil_at(&l, -.527, 6) == zbwl_oil_at(&l, .527, 6));
    assert(zbwl_launch_ball(&l, -.405, 0, 8, 400, 45, 0));
    assert(zbwl_step(&l, 1.5) && slip(&l.ball) > 3);
    assert(zbwl_step(&l, .5) && slip(&l.ball) < .01 && l.active);
    assert(zbwl_step(&l, .2) && slip(&l.ball) < .01);
    assert(zbwl_init(&l, ZBWL_OIL_HOUSE, ZBWL_DEFAULT_BALL));
    for (int i = 0; i < 2; i++) {
        double before = zbwl_oil_at(&l, 0, 5), after = zbwl_oil_at(&l, 0, 14);
        assert(zbwl_launch_ball(&l, 0, 0, 8, 0, 0, 0) && zbwl_step(&l, 4));
        assert(zbwl_oil_at(&l, 0, 5) < before && zbwl_oil_at(&l, 0, 14) > after);
        zbwl_rack(&l);
    }
}

static void flare(void) {
    for (int i = 0; i < 2; i++) {
        zbwl_lane l;
        assert(zbwl_init(&l, 0, (zbwl_ball_spec){6.8, 2.52, i ? .06 : 0}));
        assert(zbwl_launch_ball(&l, 0, 0, 8, 400, 45, 0));
        l.ball.pos[1] = 1; // isolate free precession from friction
        assert(zbwl_step(&l, .05));
        assert((l.ball.inertia[0] != l.ball.inertia[2]) == (i == 1));
        assert(i ? fabs(l.ball.omega[1]) > .1 : fabs(l.ball.omega[1]) < 1e-10);
        finite_body(&l.ball);
    }
}

static void pins(void) {
    zbwl_lane a, b;
    assert(zbwl_init(&a, 0, ZBWL_DEFAULT_BALL));
    assert(a.pins[0].pos[2] == 18.288 && fabs(a.pins[9].pos[0] - .4572) < 1e-12);
    assert(zbwl_launch_ball(&a, .12, .042, 8, 290, -30, 5));
    assert(zbwl_init(&b, 0, ZBWL_DEFAULT_BALL));
    assert(zbwl_launch_ball(&b, .12, .042, 8, 290, -30, 5));
    while (a.ball.pos[2] < 18.10) assert(a.active && zbwl_step(&a, 1. / 480));
    assert(a.ball.pos[0] > .06 && a.ball.pos[0] < .10 && a.ball.vel[0] < 0);
    assert(zbwl_step(&a, 3));
    for (int i = 0; i < 5; i++) {
        assert(zbwl_step(&b, 1));
        finite_body(&b.ball);
        for (int j = 0; j < 10; j++) finite_body(&b.pins[j]);
    }
    assert(zbwl_pins_standing(&a) <= 1 && a.pin_hits && a.ball_hits && a.kickbacks);
    assert(zbwl_init(&a, 0, ZBWL_DEFAULT_BALL));
    assert(zbwl_launch_ball(&a, .12, .042, 8, 290, -30, 5) && zbwl_step(&a, 5));
    assert(zbwl_digest(&a) == zbwl_digest(&b));
}

static void wobble(void) {
    zbwl_lane a;
    assert(zbwl_init(&a, 0, ZBWL_DEFAULT_BALL));
    zbwl_rack(&a);
    assert(zbwl_launch_ball(&a, .52, .05, 8, 0, 0, 0) && zbwl_step(&a, 4));
    assert(a.gutter && !a.ball_hits && zbwl_pins_standing(&a) == 10);
    a.pins[0].omega[2] = .6;
    assert(zbwl_step(&a, .1) && fabs(a.pins[0].quat[3]) > .001);
    assert(zbwl_step(&a, 1) && fabs(a.pins[0].quat[3]) < .001 && zbwl_pins_standing(&a) == 10);
    zbwl_rack(&a);
    a.pins[0].omega[2] = 4;
    assert(zbwl_step(&a, 1) && zbwl_pins_standing(&a) == 9);
}

static void total(int pins, int n, int score) {
    zbwl_game g = {0};
    for (int i = 0; i < n; i++) assert(zbwl_score_roll(&g, pins));
    assert(g.complete && g.score == score && !zbwl_score_roll(&g, 0));
}

static void scoring(void) {
    total(10, 12, 300);
    total(5, 21, 150);
    total(0, 20, 0);
    zbwl_game g = {0};
    assert(zbwl_score_roll(&g, 10) && zbwl_score_roll(&g, 7));
    assert(!zbwl_score_roll(&g, 4) && zbwl_score_roll(&g, 3));
    for (int i = 0; i < 14; i++) assert(zbwl_score_roll(&g, 0));
    assert(zbwl_score_roll(&g, 10) && zbwl_score_roll(&g, 8));
    assert(!zbwl_score_roll(&g, 3) && zbwl_score_roll(&g, 2));
    assert(g.complete && g.score == 50);
}

static void guards(void) {
    zbwl_lane l;
    assert(zbwl_init(&l, 0, ZBWL_DEFAULT_BALL));
    uint64_t h = zbwl_digest(&l);
    assert(!zbwl_init(&l, 4, ZBWL_DEFAULT_BALL));
    assert(!zbwl_init(&l, 0, (zbwl_ball_spec){NAN, 2.52, 0}));
    assert(!zbwl_init(&l, 0, (zbwl_ball_spec){6, 2.52, .061}));
    assert(!zbwl_launch_ball(&l, 0, 0, 8, NAN, 0, 0));
    assert(!zbwl_launch_ball(&l, 0, INFINITY, 8, 0, 0, 0));
    assert(!zbwl_step(&l, NAN) && !zbwl_step(&l, -1) && !zbwl_step(&l, INFINITY));
    assert(zbwl_oil_at(&l, NAN, 5) == 0 && zbwl_digest(&l) == h);
}

static double energy(const double L[3], const double I[3]) {
    double h = 0;
    for (int i = 0; i < 3; i++) h += .5 * L[i] * L[i] / I[i];
    return h;
}

static void conservation(void) {
    zbwl_construction d = zbwl_design(ZBWL_MAT_URETHANE, ZBWL_CORE_MASS_BIAS);
    zbwl_ball_physics p;
    assert(zbwl_build_ball_physics(&p, &d));
    assert(p.moments[0] < p.moments[1] && p.moments[1] < p.moments[2]);
    assert(fabs(p.I[0][1]) > 1e-6);
    double q[4] = {1}, L[3] = {.9, .5, -.82}, unit[3] = {1,1,1};
    double h = energy(L, p.moments), c = energy(L, unit), dh = 0, dc = 0;
    for (int i = 1; i <= 10000; i++) {
        zbwl_hamiltonian_free_step(q, L, p.moments, 1./480);
        dh = fmax(dh, fabs(energy(L, p.moments) / h - 1));
        dc = fmax(dc, fabs(energy(L, unit) / c - 1));
        assert(isfinite(energy(L, p.moments)) && dh < 1e-6 && dc < 1e-6);
        if (i == 2000) assert(fabs(L[1] - .5) > .01);
    }
    assert(fabs(q[0]*q[0] + 2*energy(q+1, unit) - 1) < 1e-12);
    printf("Maximum relative errors in 10000 steps: energy %.3g, squared momentum %.3g\n", dh, dc);
}

static void eigenpairs(const zbwl_ball_physics *p) {
    for (int i = 0; i < 3; i++)
        for (int j = 0; j < 3; j++) {
            double a = 0, b = 0;
            for (int k = 0; k < 3; k++) {
                a += p->I[i][k] * p->R_p[k][j];
                b += p->R_p[k][i] * p->R_p[k][j];
            }
            assert(fabs(a - p->moments[j] * p->R_p[i][j]) < 1e-13);
            assert(fabs(b - (i == j)) < 1e-13);
        }
}

static void drilling(void) {
    zbwl_construction d = zbwl_design(ZBWL_MAT_REACTIVE_SOLID, ZBWL_CORE_SPHERE);
    zbwl_ball_physics p, a;
    assert(zbwl_build_ball_physics(&a, &d));
    assert(a.differential == 0 && a.r_cm[1] == 0);
    d.hole_count = 3;
    d.holes[0] = (zbwl_hole){{.6, 1, 0}, .026, .058};
    d.holes[1] = (zbwl_hole){{-.4, 1, .33}, .020, .04};
    d.holes[2] = (zbwl_hole){{-.4, 1, -.36}, .019, .04};
    assert(zbwl_build_ball_physics(&p, &d));
    double loss = 0;
    for (int i = 0; i < 3; i++) {
        double r = d.holes[i].diameter_m / 2, h = d.holes[i].depth_m, t = d.cover.thickness_m;
        loss += acos(-1) * r*r * (t*d.cover.density + (h-t)*d.filler_density);
        assert(fabs(p.moments[i] - a.moments[i]) > 1e-6);
    }
    assert(fabs(a.mass - loss - p.mass) < 1e-12 && p.r_cm[1] < -.0001);
    eigenpairs(&p);
    zbwl_lane l;
    assert(zbwl_init_physical(&l, 0, &d));
    assert(zbwl_launch_ball(&l, 0, 0, 8, 0, 0, 0) && zbwl_step(&l, 1./480));
    assert(hypot(l.torque_cm[0], l.torque_cm[2]) > .001);
    d.hole_count = 2;
    d.holes[0] = (zbwl_hole){{1, 0, 0}, .002, .029};
    d.holes[1] = (zbwl_hole){{.984808, .173648, 0}, .02588, .040};
    assert(!zbwl_build_ball_physics(&p, &d));
    d.hole_count = 4;
    assert(!zbwl_build_ball_physics(&p, &d));
}

static zbwl_lane shot(zbwl_material m, zbwl_core core) {
    zbwl_construction d = zbwl_design(m, core);
    zbwl_lane l;
    assert(zbwl_init_physical(&l, ZBWL_OIL_SPORT_FLAT, &d));
    eigenpairs(&l.physics);
    assert(zbwl_launch_ball(&l, -.25, 0, 9, 400, 25, 8));
    assert(zbwl_step(&l, 1.8) && l.active && l.ball.pos[2] > 14);
    return l;
}

// RMS distance of the film from the launch-axis equator on the unit sphere.
static double width(const zbwl_lane *l) {
    double sum = 0, rad = acos(-1)/180;
    for (int i = 0; i < 16; i++)
        for (int j = 0; j < 8; j++) {
            double y = (j+.5)/4-1, a = (i+.5)*22.5*rad, r = sqrt(1-y*y);
            double dir[3] = {r*cos(a), y, r*sin(a)};
            double oil = zbwl_ball_oil_at(l, dir);
            assert(oil == l->oil_ball[i][j] && oil >= 0 && oil <= 1);
            double distance = r*cos(a+25*rad)*cos(8*rad) + y*sin(8*rad);
            sum += oil * distance * distance;
        }
    return sqrt(sum/l->pickup);
}

static double carry(const zbwl_lane *l) {
    double sum = 0;
    for (int i = 0; i < 13; i++)
        for (int k = 13; k < 20; k++) sum += l->oil[i][k];
    return sum;
}

static void materials(void) {
    zbwl_lane a = shot(ZBWL_MAT_POLYESTER, ZBWL_CORE_SPHERE);
    zbwl_lane b = shot(ZBWL_MAT_URETHANE, ZBWL_CORE_SPHERE);
    zbwl_lane c = shot(ZBWL_MAT_REACTIVE_SOLID, ZBWL_CORE_SPHERE);
    zbwl_lane d = shot(ZBWL_MAT_URETHANE, ZBWL_CORE_ASYM_ELLIPSOID);
    assert(c.ball.pos[0]+.25 > 1.7*(b.ball.pos[0]+.25));
    assert(b.ball.pos[0]+.25 > 2*(a.ball.pos[0]+.25));
    assert(carry(&b) > .001 && carry(&b) > 3*carry(&c));
    assert(c.absorbed > b.absorbed && b.absorbed > a.absorbed);
    assert(width(&d) > 1.2*width(&b));
    printf("Hook (m) %.3f %.3f %.3f, film width %.3f vs %.3f\n",
           a.ball.pos[0]+.25, b.ball.pos[0]+.25, c.ball.pos[0]+.25, width(&b), width(&d));
    (void)shot(ZBWL_MAT_REACTIVE_PEARL, ZBWL_CORE_LIGHTBULB);
    (void)shot(ZBWL_MAT_REACTIVE_HYBRID, ZBWL_CORE_MASS_BIAS);
}

int main(void) {
    conservation();
    drilling();
    materials();
    oil();
    flare();
    pins();
    wobble();
    scoring();
    guards();
    puts("All bowling checks passed.");
}
