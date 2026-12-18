/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 *
 * Qualification tests: queue at red, lane changes, signal safety,
 * fail-closed validation and bit-exact determinism.
 */
#include "ztraffic/ztraffic.h"

#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

#define CHECK(cond) check((cond), #cond, __LINE__)
#define QUEUE 20
#define FLOW 8

static int fails;
static const struct ztrf_idm_params idm = { 15.0, 1.5, 2.0, 8.0, 2.0, 1.5 };

static void check(int ok, const char *what, int line)
{
    if (!ok && ++fails <= 20)
        printf("FAIL line %d: %s\n", line, what);
}

/* Step a queue; returns the worst gap seen and adds up clamps. */
static double drive(struct ztrf_car *cars, uint32_t light, int steps,
                    uint32_t *clamps, double *decel)
{
    const struct ztrf_gate gate = { 0.0, light, 0u };
    double worst = ZTRF_NO_GAP;

    for (int s = 0; s < steps; ++s) {
        struct ztrf_report r = { 0 };
        CHECK(ztrf_lane_step(&idm, cars, QUEUE, &gate, 0.1, &r) == ZTRF_OK);
        worst = r.min_gap < worst ? r.min_gap : worst;
        *clamps += r.clamps;
        *decel = r.max_decel > *decel ? r.max_decel : *decel;
    }
    return worst;
}

static uint64_t test_queue(void)
{
    struct ztrf_car cars[QUEUE];
    uint32_t clamps = 0u;
    double decel = 0.0;
    uint64_t digest = 0u;

    for (int i = 0; i < QUEUE; ++i)
        cars[i] = (struct ztrf_car){ -150.0 - 32.0 * i, 15.0, 4.5 };
    CHECK(drive(cars, ZTRF_RED, 3000, &clamps, &decel) >= idm.s0);
    for (int i = 0; i < QUEUE; ++i) {
        CHECK(cars[i].pos <= 0.0);
        CHECK(cars[i].speed < 0.05);
        if (i > 0)
            CHECK(cars[i - 1].pos - cars[i - 1].length - cars[i].pos >=
                  idm.s0);
    }
    CHECK(cars[0].pos > -idm.s0 - 1.0); /* queued at the line, not early */
    CHECK(clamps == 0u);                /* smooth: the model alone stops */
    CHECK(decel > 0.5 && decel <= idm.b_max);
    CHECK(drive(cars, ZTRF_GREEN, 900, &clamps, &decel) >= idm.s0);
    CHECK(cars[QUEUE - 1].pos > 0.0);
    CHECK(cars[QUEUE - 1].speed > 8.0);
    CHECK(clamps == 0u);
    CHECK(ztrf_digest(cars, QUEUE, NULL, &digest) == ZTRF_OK);
    return digest;
}

static void test_emergency(void)
{
    /* A cut-in far inside stopping distance: the clamp must hold. */
    struct ztrf_car cars[2] = { { 20.0, 0.0, 4.0 }, { 13.0, 30.0, 4.0 } };
    struct ztrf_report r = { 0 };
    uint32_t clamps = 0u;

    for (int s = 0; s < 50; ++s) {
        CHECK(ztrf_lane_step(&idm, cars, 2u, NULL, 0.25, &r) == ZTRF_OK);
        CHECK(r.min_gap >= idm.s0);
        CHECK(cars[1].speed >= 0.0);
        clamps += r.clamps;
    }
    CHECK(clamps > 0u);
}

static uint32_t lane_reason(const struct ztrf_mobil_view *view,
                            double *follower)
{
    const struct ztrf_mobil_params m = { 0.3, 4.0, 0.2 };
    struct ztrf_lane_decision d = { 0.0, 0.0, 99u };

    CHECK(ztrf_mobil_evaluate(&idm, &m, view, &d) == ZTRF_OK);
    *follower = d.new_follower_accel;
    return d.reason;
}

static void test_mobil(void)
{
    const struct ztrf_car ego = { 0.0, 14.0, 4.5 };
    const struct ztrf_car truck = { 30.0, 7.0, 12.0 };
    const struct ztrf_car fast = { -14.0, 28.0, 4.5 };
    const struct ztrf_car far_back = { -200.0, 14.0, 4.5 };
    const struct ztrf_car beside = { 1.0, 14.0, 4.5 };
    const struct ztrf_car wall = { 9.0, 0.0, 4.0 };
    struct ztrf_mobil_view v = { &ego, &truck, NULL, NULL, NULL };
    double a = 0.0;

    CHECK(lane_reason(&v, &a) == ZTRF_LANE_APPROVED);
    v.new_follower = &fast;
    CHECK(lane_reason(&v, &a) == ZTRF_LANE_UNSAFE_FOLLOWER);
    CHECK(a < -4.0);
    v.new_follower = &far_back;
    CHECK(lane_reason(&v, &a) == ZTRF_LANE_APPROVED);
    CHECK(a >= -4.0);
    v.new_follower = &beside;
    CHECK(lane_reason(&v, &a) == ZTRF_LANE_NO_GAP);
    v.new_follower = NULL;
    v.new_leader = &wall;
    CHECK(lane_reason(&v, &a) == ZTRF_LANE_UNSAFE_EGO);
    v.new_leader = NULL;
    v.old_leader = NULL;
    CHECK(lane_reason(&v, &a) == ZTRF_LANE_NO_GAIN);
}

/* Orthogonal approaches never both move, and all-red separates them. */
static void test_phases(void)
{
    const struct ztrf_signal_cfg cfg = { 10.0, 4.0, 2.0 };
    struct ztrf_signal sig;
    uint32_t last = ZTRF_NS, changes = 0u, quiet = 0u;

    CHECK(ztrf_signal_init(&sig, &cfg) == ZTRF_OK);
    for (int s = 0; s < 2000; ++s) {
        uint32_t ns = 9u, ew = 9u;
        CHECK(ztrf_signal_light(&sig, ZTRF_NS, &ns) == ZTRF_OK);
        CHECK(ztrf_signal_light(&sig, ZTRF_EW, &ew) == ZTRF_OK);
        CHECK(ns == ZTRF_RED || ew == ZTRF_RED);
        if (ns == ZTRF_RED && ew == ZTRF_RED) {
            ++quiet;
        } else {
            uint32_t now = ns != ZTRF_RED ? ZTRF_NS : ZTRF_EW;
            if (now != last) {
                CHECK(quiet >= 19u);
                ++changes;
                last = now;
            }
            quiet = 0u;
        }
        CHECK(ztrf_signal_step(&sig, 0.1) == ZTRF_OK);
    }
    CHECK(changes >= 10u);
}

struct approach {
    struct ztrf_car cars[FLOW];
    uint32_t axis;
};

static int inside(const struct ztrf_car *c)
{
    return c->pos > 0.0 && c->pos - c->length < 12.0;
}

/* Reserve on approach, give back on exit or when told to stop. */
static void book(struct approach *a, struct ztrf_zone *z,
                 const struct ztrf_signal *sig)
{
    for (uint32_t i = 0; i < FLOW; ++i) {
        const struct ztrf_car *c = &a->cars[i];
        uint32_t id = a->axis * 100u + i;
        struct ztrf_gate g;
        int holds = 0;
        double reach = c->speed * c->speed / 4.0 + 5.0;

        CHECK(ztrf_gate_from_signal(sig, z, a->axis, 0.0, 0, &g) == ZTRF_OK);
        CHECK(ztrf_gate_holds(&idm, c, &g, &holds) == ZTRF_OK);
        if (c->pos - c->length >= 12.0 || (holds && c->pos <= 0.0))
            (void)ztrf_zone_release(z, id);
        else if (c->pos > -reach)
            (void)ztrf_zone_reserve(z, sig, a->axis, id);
    }
}

static void test_intersection(void)
{
    const struct ztrf_signal_cfg cfg = { 12.0, 4.0, 2.0 };
    struct approach road[2] = { { .axis = ZTRF_NS }, { .axis = ZTRF_EW } };
    struct ztrf_signal sig;
    struct ztrf_zone zone;
    int used[2] = { 0, 0 };

    for (int i = 0; i < FLOW; ++i) {
        road[0].cars[i] = (struct ztrf_car){ -60.0 - 55.0 * i, 12.0, 4.5 };
        road[1].cars[i] = (struct ztrf_car){ -75.0 - 55.0 * i, 12.0, 4.5 };
    }
    CHECK(ztrf_signal_init(&sig, &cfg) == ZTRF_OK);
    CHECK(ztrf_zone_init(&zone) == ZTRF_OK);
    for (int s = 0; s < 2400; ++s) {
        int now[2] = { 0, 0 };
        for (int r = 0; r < 2; ++r) {
            struct ztrf_gate g;
            book(&road[r], &zone, &sig);
            CHECK(ztrf_gate_from_signal(&sig, &zone, road[r].axis, 0.0, 0,
                                        &g) == ZTRF_OK);
            CHECK(ztrf_lane_step(&idm, road[r].cars, FLOW, &g, 0.1, NULL) ==
                  ZTRF_OK);
            for (int i = 0; i < FLOW; ++i)
                now[r] |= inside(&road[r].cars[i]);
            used[r] |= now[r];
        }
        CHECK(!(now[0] && now[1]));
        CHECK(ztrf_signal_step(&sig, 0.1) == ZTRF_OK);
    }
    CHECK(used[0] && used[1]);
    CHECK(road[0].cars[FLOW - 1].pos > 12.0);
    CHECK(road[1].cars[FLOW - 1].pos > 12.0);
}

static void test_reservation(void)
{
    const struct ztrf_signal_cfg cfg = { 10.0, 4.0, 2.0 };
    struct ztrf_signal sig;
    struct ztrf_zone z;
    struct ztrf_gate g = { 0 };

    CHECK(ztrf_signal_init(&sig, &cfg) == ZTRF_OK);
    CHECK(ztrf_zone_init(&z) == ZTRF_OK);
    CHECK(ztrf_zone_reserve(&z, &sig, ZTRF_EW, 1u) == ZTRF_E_BUSY);
    for (uint32_t i = 0; i < ZTRF_ZONE_MAX; ++i)
        CHECK(ztrf_zone_reserve(&z, &sig, ZTRF_NS, i) == ZTRF_OK);
    CHECK(ztrf_zone_reserve(&z, &sig, ZTRF_NS, 0u) == ZTRF_OK);
    CHECK(ztrf_zone_reserve(&z, &sig, ZTRF_NS, 999u) == ZTRF_E_FULL);
    sig.phase = ZTRF_EW_GREEN;
    CHECK(ztrf_zone_reserve(&z, &sig, ZTRF_EW, 500u) == ZTRF_E_BUSY);
    CHECK(ztrf_gate_from_signal(&sig, &z, ZTRF_EW, 0.0, 0, &g) == ZTRF_OK);
    CHECK(g.light == ZTRF_GREEN && g.occupied == 1u);
    CHECK(ztrf_zone_release(&z, 999u) == ZTRF_E_RANGE);
    for (uint32_t i = 0; i < ZTRF_ZONE_MAX; ++i)
        CHECK(ztrf_zone_release(&z, i) == ZTRF_OK);
    CHECK(ztrf_zone_reserve(&z, &sig, ZTRF_EW, 500u) == ZTRF_OK);
}

static void test_crosswalk(void)
{
    struct ztrf_car car = { -80.0, 14.0, 4.5 };
    struct ztrf_gate g = { 0.0, ZTRF_GREEN, 1u };

    for (int s = 0; s < 600; ++s)
        CHECK(ztrf_lane_step(&idm, &car, 1u, &g, 0.1, NULL) == ZTRF_OK);
    CHECK(car.pos <= 0.0 && car.pos > -idm.s0 - 1.0 && car.speed < 0.05);
    g.occupied = 0u;
    for (int s = 0; s < 150; ++s)
        CHECK(ztrf_lane_step(&idm, &car, 1u, &g, 0.1, NULL) == ZTRF_OK);
    CHECK(car.pos > 0.0);

    /* Too close to stop comfortably on yellow: go; on red at rest: stay. */
    struct ztrf_car near_line = { -10.0, 14.0, 4.5 };
    int holds = 9;
    g.light = ZTRF_YELLOW;
    CHECK(ztrf_gate_holds(&idm, &near_line, &g, &holds) == ZTRF_OK);
    CHECK(holds == 0);
    near_line.speed = 0.0;
    CHECK(ztrf_gate_holds(&idm, &near_line, &g, &holds) == ZTRF_OK);
    CHECK(holds == 1);
}

/* 1 m short at 14 m/s: far too late to brake, but red and occupied hold. */
static void test_close_stop(void)
{
    const struct ztrf_gate gates[] = {
        { 0.0, ZTRF_GREEN, 1u },
        { 0.0, ZTRF_YELLOW, 1u },
        { 0.0, ZTRF_RED, 0u },
    };

    for (size_t i = 0; i < sizeof gates / sizeof gates[0]; ++i) {
        struct ztrf_car car = { -1.0, 14.0, 4.5 };
        struct ztrf_report r = { 0 };
        int holds = 0;

        CHECK(ztrf_gate_holds(&idm, &car, &gates[i], &holds) == ZTRF_OK);
        CHECK(holds == 1);
        CHECK(ztrf_lane_step(&idm, &car, 1u, &gates[i], 0.1, &r) == ZTRF_OK);
        CHECK(r.max_decel == idm.b_max);
        CHECK(r.clamps >= 1u);
        CHECK(car.pos <= gates[i].stop_pos);
        CHECK(car.speed == 0.0);
    }
}

static void test_bad_lane(void)
{
    const struct ztrf_car good[2] = { { 0.0, 10.0, 4.0 },
                                      { -20.0, 10.0, 4.0 } };
    const struct ztrf_car bad[] = {
        { NAN, 1.0, 4.0 },    { INFINITY, 1.0, 4.0 }, { -20.0, NAN, 4.0 },
        { -20.0, -1.0, 4.0 }, { -20.0, 1.0, -4.0 },
    };
    struct ztrf_car cars[2];
    struct ztrf_idm_params p = idm;

    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; ++i) {
        cars[0] = good[0];
        cars[1] = bad[i];
        CHECK(ztrf_lane_step(&idm, cars, 2u, NULL, 0.1, NULL) ==
              ZTRF_E_RANGE);
        CHECK(memcmp(&cars[0], &good[0], sizeof cars[0]) == 0);
    }
    memcpy(cars, good, sizeof cars);
    CHECK(ztrf_lane_step(&idm, cars, 2u, NULL, 0.0, NULL) == ZTRF_E_RANGE);
    CHECK(ztrf_lane_step(&idm, cars, 2u, NULL, -0.1, NULL) == ZTRF_E_RANGE);
    CHECK(ztrf_lane_step(&idm, cars, 2u, NULL, NAN, NULL) == ZTRF_E_RANGE);
    p.s0 = -2.0;
    CHECK(ztrf_lane_step(&p, cars, 2u, NULL, 0.1, NULL) == ZTRF_E_RANGE);
    CHECK(ztrf_lane_step(&idm, cars, 2u, NULL, 0.1,
                         (struct ztrf_report *)cars) == ZTRF_E_ALIAS);
    CHECK(memcmp(cars, good, sizeof cars) == 0);
    cars[1].pos = -2.0; /* overlaps the leader */
    CHECK(ztrf_lane_step(&idm, cars, 2u, NULL, 0.1, NULL) == ZTRF_E_ORDER);
    CHECK(ztrf_lane_step(&idm, NULL, 2u, NULL, 0.1, NULL) == ZTRF_E_NULL);
}

static void test_bad_calls(void)
{
    struct ztrf_signal sig;
    struct ztrf_signal_cfg cfg = { 10.0, 4.0, 0.0 };
    struct ztrf_car ego = { 0.0, 10.0, 4.0 };
    const struct ztrf_mobil_view v = { &ego, NULL, NULL, NULL, NULL };
    const struct ztrf_mobil_params m = { 0.3, 4.0, 0.2 };
    struct ztrf_leader lead = { NAN, 0.0 };
    double a = 7.0;

    CHECK(ztrf_signal_init(&sig, &cfg) == ZTRF_E_RANGE);
    cfg.all_red_s = 2.0;
    CHECK(ztrf_signal_init(&sig, &cfg) == ZTRF_OK);
    CHECK(ztrf_signal_step(&sig, INFINITY) == ZTRF_E_RANGE);
    CHECK(ztrf_idm_accel(&idm, 5.0, &lead, &a) == ZTRF_E_RANGE);
    lead.gap = -1.0;
    CHECK(ztrf_idm_accel(&idm, 5.0, &lead, &a) == ZTRF_E_RANGE);
    CHECK(a == 7.0);
    CHECK(ztrf_idm_accel(&idm, 5.0, NULL, &ego.speed) == ZTRF_OK);
    ego.speed = 10.0;
    CHECK(ztrf_mobil_evaluate(&idm, &m, &v,
                              (struct ztrf_lane_decision *)&ego) ==
          ZTRF_E_ALIAS);
    CHECK(ego.speed == 10.0);
    CHECK(ztrf_digest(&ego, 1u, NULL, (uint64_t *)&ego) == ZTRF_E_ALIAS);
}

int main(void)
{
    uint64_t digest = test_queue();

    CHECK(digest == UINT64_C(0x6ba981843a24e36e)); /* same on gcc and clang */
    CHECK(digest == test_queue());
    test_emergency();
    test_mobil();
    test_phases();
    test_intersection();
    test_reservation();
    test_crosswalk();
    test_close_stop();
    test_bad_lane();
    test_bad_calls();
    printf("ztraffic digest=%016" PRIx64 " fails=%d\n", digest, fails);
    return fails != 0;
}
