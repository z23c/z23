#include "zmultibody/zmultibody.h"
#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
static uint64_t digest = UINT64_C(14695981039346656037);
static void record(double v) {
    digest = (digest ^ (uint64_t)llround(v * 1e6)) * UINT64_C(1099511628211);
}
static zm_body body(void) {
    return (zm_body){
        .rotation.w = 1, .inverse_mass = 1, .inverse_inertia = {{1, 0, 0}, {0, 1, 0}, {0, 0, 1}}};
}
static zm_joint joint(zm_kind kind) {
    return (zm_joint){.kind = kind, .b = 1, .frame_a.w = 1, .frame_b.w = 1};
}
static zm_world setup(zm_body *b, zm_joint *j) {
    b[0] = (zm_body){.rotation.w = 1};
    b[1] = body();
    return (zm_world){.bodies = b,
                      .n = 2,
                      .joints = j,
                      .m = 1,
                      .dt = 0.005,
                      .iterations = 10,
                      .projection = 4,
                      .beta = 0.2};
}
static void pendulum(void) {
    zm_body b[2];
    zm_joint j = joint(ZM_BALL);
    zm_world w = setup(b, &j);
    j.anchor_b.y = 1;
    b[1].position.y = -1;
    b[1].velocity.x = b[1].spin.z = 1;
    w.gravity.y = -9.81;
    w.dt = 0.0001;
    for (unsigned i = 0; i < 50000; i++) {
        assert(zm_step(&w));
        zm_body a = b[1];
        double s = a.rotation.v.z, c = a.rotation.w;
        assert(hypot(a.position.x - 2 * s * c, a.position.y + 1 - 2 * s * s) < 1e-4);
        double energy =
            9.81 * (1 + a.position.y) +
            0.5 * (a.velocity.x * a.velocity.x + a.velocity.y * a.velocity.y + a.spin.z * a.spin.z);
        assert(fabs(energy - 1) < 0.002);
        if (i % 1000 == 0)
            record(a.position.x);
    }
}
static void hinge(void) {
    zm_body b[2];
    zm_joint j = joint(ZM_HINGE);
    zm_world w = setup(b, &j);
    j.capacity = 4;
    j.target = 1;
    j.limited = true;
    j.lower = -1;
    j.upper = 0.7;
    for (unsigned i = 0; i < 300; i++) {
        assert(zm_step(&w));
        assert(fabs(j.cache[5]) <= 4 * w.dt);
        if (i < 100)
            assert(fabs(b[1].spin.x - fmin(1, 4 * w.dt * (i + 1))) < 1e-9);
        record(b[1].spin.x);
    }
    assert(fabs(2 * asin(b[1].rotation.v.x) - 0.7) < 1e-9);
    assert(fabs(b[1].spin.x) < 1e-9);
}
static void slider(void) {
    zm_body b[2];
    zm_joint j = joint(ZM_SLIDER);
    zm_world w = setup(b, &j);
    j.target = 2;
    j.capacity = 10;
    j.limited = true;
    j.upper = 1;
    w.gravity = (zm_vec){0, -9.81, 3};
    b[1].spin.y = 2;
    for (unsigned i = 0; i < 200; i++) {
        assert(zm_step(&w));
        assert(hypot(b[1].position.y, b[1].position.z) < 1e-5);
        if (i == 50)
            assert(fabs(b[1].velocity.x - 2) < 1e-9);
        record(b[1].position.x);
    }
    assert(fabs(b[1].position.x - 1) < 1e-9);
}
static void islands(void) {
    zm_body b[5];
    zm_joint j[4] = {joint(ZM_BALL), joint(ZM_BALL), joint(ZM_SLIDER), joint(ZM_SLIDER)};
    zm_world w = setup(b, j);
    w.n = 5;
    w.m = 4;
    w.sleep_steps = 4;
    w.sleep_speed = 1e-6;
    b[2] = b[3] = b[4] = body();
    j[0].a = 1;
    j[0].b = 2;
    j[1].a = 3;
    j[1].b = 4;
    j[3].b = 3;
    for (unsigned i = 0; i < 6; i++)
        assert(zm_step(&w));
    assert(w.islands == 2 && b[1].island == b[2].island && b[3].island == b[4].island);
    assert(b[1].island != b[3].island && b[2].asleep && b[3].asleep);
    b[4].velocity.x = 2;
    assert(zm_step(&w));
    assert(b[1].asleep && b[2].asleep && !b[3].asleep && !b[4].asleep);
    assert(fabs(b[3].velocity.x - 1) < 1e-9);
    record(b[3].velocity.x);
    w.m = 3;
    for (unsigned i = 0; i < 4; i++) {
        b[i + 1] = body();
        b[i + 1].asleep = i != 1;
        j[i] = joint(ZM_BALL);
        j[i].a = i + 1;
        j[i].b = i + 2;
    }
    assert(zm_step(&w));
    for (unsigned i = 1; i <= 4; i++)
        assert(b[i].island == b[4].island && !b[i].asleep);
}
static void slow_motor(void) {
    zm_body b[2];
    zm_joint j = joint(ZM_HINGE);
    zm_world w = setup(b, &j);
    b[0] = body();
    w.sleep_steps = 1;
    w.sleep_speed = 0.1;
    assert(zm_step(&w));
    assert(b[0].asleep && b[1].asleep);

    j.capacity = 10;
    j.target = 0.02;
    w.gravity.y = -1;
    for (unsigned step = 1; step <= 8; step++) {
        assert(zm_step(&w));
        assert(fabs(b[1].spin.x - b[0].spin.x - j.target) < 1e-12);
        for (unsigned i = 0; i < 2; i++) {
            assert(!b[i].asleep && b[i].quiet == 0);
            assert(fabs(b[i].velocity.y + w.dt * step) < 1e-12);
            assert(fabs(b[i].position.y + w.dt * w.dt * step * (step + 1) / 2) < 1e-12);
        }
    }
}
static void contact(void) {
    zm_body b[2];
    zm_joint j = joint(ZM_CONTACT);
    zm_world w = setup(b, &j);
    j.normal.y = 1;
    j.friction = 0.25;
    b[1].velocity = (zm_vec){1, -2, 1};
    assert(zm_step(&w));
    assert(b[1].velocity.y == 0 && b[1].velocity.x == 0.5 && b[1].velocity.z == 0.5);
    record(j.cache[0]);
    b[1].position.y = -0.1;
    w.beta = 0;
    assert(zm_step(&w));
    assert(b[1].velocity.y == 0 && fabs(b[1].position.y) < 1e-4);
}
static void cone(void) {
    zm_body b[2];
    zm_joint j = joint(ZM_CONE);
    zm_world w = setup(b, &j);
    j.swing = 0.5;
    j.lower = -0.3;
    j.upper = 0.3;
    b[1].spin.y = 1;
    for (unsigned i = 0; i < 150; i++)
        assert(zm_step(&w));
    assert(fabs(2 * asin(b[1].rotation.v.y) - 0.5) < 1e-9);
    b[1].rotation = (zm_quat){.w = 1};
    b[1].spin = (zm_vec){1, 0, 0};
    for (unsigned i = 0; i < 100; i++)
        assert(zm_step(&w));
    assert(fabs(2 * asin(b[1].rotation.v.x) - 0.3) < 1e-9);
    record(b[1].rotation.v.x);
}
static void guards(void) {
    zm_body b[2];
    zm_joint j = joint(ZM_BALL);
    zm_world w = setup(b, &j);
    assert(!zm_step(NULL));
    w.bodies = NULL;
    assert(!zm_step(&w));
    w.bodies = b;
    w.joints = (zm_joint *)(void *)b;
    assert(!zm_step(&w));
    w.joints = &j;
    w.n = SIZE_MAX;
    assert(!zm_step(&w));
    w.n = 2;
    w.m = SIZE_MAX;
    assert(!zm_step(&w));
    w.m = 1;
    w.dt = NAN;
    assert(!zm_step(&w));
    w.dt = 0.01;
    b[1].velocity.x = DBL_MAX;
    assert(!zm_step(&w));
    b[1].velocity.x = 0;
    j.a = 1;
    assert(!zm_step(&w));
    j.a = 0;
    b[1].inverse_inertia.x.z = NAN;
    assert(!zm_step(&w));
}
static void tensor_response(void) {
    zm_body b[2];
    zm_joint j = joint(ZM_CONTACT);
    zm_world w = setup(b, &j);
    w.projection = 0;
    w.cfm = 1;
    w.iterations = 1;
    j.normal.y = 1;
    j.anchor_a.x = j.anchor_b.x = 1;
    b[1].inverse_inertia = (zm_matrix){{1, 0, 0.5}, {0, 1, 0}, {0.5, 0, 2}};
    b[1].velocity.y = -4;
    assert(zm_step(&w));
    assert(j.rows[0].k == 3 && j.cache[0] == 1);
    assert(b[1].velocity.y == -3);
    zm_vec expected = b[1].inverse_inertia.z;
    assert(fabs(b[1].spin.x - expected.x) < 1e-10);
    assert(fabs(b[1].spin.y - expected.y) < 1e-10);
    assert(fabs(b[1].spin.z - expected.z) < 1e-10);
    double angle = w.dt * sqrt(4.25);
    assert(fabs(b[1].rotation.v.x - 0.5 * sin(angle / 2) / sqrt(4.25)) < 1e-12);
    assert(fabs(b[1].rotation.v.z - 2 * sin(angle / 2) / sqrt(4.25)) < 1e-12);
    record(b[1].spin.x);
}
static void warm_start(void) {
    zm_body b[3];
    zm_joint j[2] = {joint(ZM_BALL), joint(ZM_BALL)};
    zm_world w = setup(b, j);
    w.n = 3;
    w.m = 2;
    b[2] = body();
    j[1].a = 1;
    j[1].b = 2;
    w.gravity.y = -10;
    w.beta = 0;
    w.projection = 0;
    w.iterations = 48;
    assert(zm_step(&w));
    assert(fabs(j[0].cache[1] - 0.1) < 1e-12 && fabs(j[1].cache[1] - 0.05) < 1e-12);
    w.iterations = 1;
    assert(zm_step(&w));
    assert(fabs(b[1].velocity.y) + fabs(b[2].velocity.y) < 1e-12);
    record(j[0].cache[1]);
}
int main(void) {
    pendulum();
    hinge();
    slider();
    islands();
    slow_motor();
    contact();
    cone();
    guards();
    tensor_response();
    warm_start();
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
