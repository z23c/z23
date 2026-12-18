/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "../app/scenarios.h"

#include <string.h>

static bool rejected_step(struct zag_run *run, struct zairground_controls u,
                          double dt, size_t capacity)
{
    unsigned char before[sizeof run->state];
    memcpy(before, &run->state, sizeof before);
    ZAG_CHECK(!zairground_step(&run->config, &u, &run->runway, dt, run->scratch,
                               capacity, &run->state));
    ZAG_CHECK(memcmp(before, &run->state, sizeof before) == 0);
    return true;
}

static bool rejected_inputs(void)
{
    struct zag_run run = {
        .config = zairground_reference(ZAG_TRICYCLE), .runway.surface = ZC_DRY, .hz = 60
    };
    const double dt = 1.0/60;
    struct zairground_controls valid = {.flight.throttle = 0.5};
    ZAG_CHECK(zairground_park(&run.config, &run.runway, &run.state));
    ZAG_CHECK(rejected_step(&run, valid, 0, zag_scratch_count));
    ZAG_CHECK(rejected_step(&run, valid, 0.1, zag_scratch_count));
    ZAG_CHECK(rejected_step(&run, valid, NAN, zag_scratch_count));
    ZAG_CHECK(rejected_step(&run, valid, dt, 0));
    ZAG_CHECK(rejected_step(&run, (struct zairground_controls){.left_brake = -0.1},
                            dt, zag_scratch_count));
    ZAG_CHECK(rejected_step(&run, (struct zairground_controls){.steer = NAN},
                            dt, zag_scratch_count));
    run.runway.wind_mps.z = INFINITY;
    ZAG_CHECK(rejected_step(&run, valid, dt, zag_scratch_count));
    return true;
}

static bool rejected_geometry(void)
{
    struct zag_run run = {
        .config = zairground_reference(ZAG_TRICYCLE), .runway.surface = ZC_DRY, .hz = 60
    };
    ZAG_CHECK(zairground_park(&run.config, &run.runway, &run.state));
    run.config.gear[2].point_m = run.config.gear[1].point_m;
    ZAG_CHECK(rejected_step(&run, (struct zairground_controls){0}, 1.0/60, zag_scratch_count));
    unsigned char before[sizeof run.state];
    memcpy(before, &run.state, sizeof before);
    ZAG_CHECK(!zairground_park(&run.config, &run.runway, &run.state));
    ZAG_CHECK(memcmp(before, &run.state, sizeof before) == 0);
    run.config = zairground_reference(ZAG_TRICYCLE);
    run.config.aircraft.induced_k = NAN;
    ZAG_CHECK(rejected_step(&run, (struct zairground_controls){0}, 1.0/60, zag_scratch_count));
    run.config = zairground_reference(ZAG_TRICYCLE);
    run.config.propeller.hub = 2*run.config.propeller.radius;
    ZAG_CHECK(rejected_step(&run, (struct zairground_controls){0}, 1.0/60, zag_scratch_count));
    return true;
}

static bool skid_touchdown(struct zag_run *run)
{
    run->state = (struct zairground_state){
        .aircraft.pos_m.z = 1.05, .aircraft.vel_mps = {0.4, 0.1, -0.8},
        .aircraft.ori.w = 1, .phase = ZAG_AIRBORNE
    };
    struct zairground_controls u = {.steer = 0.5, .left_brake = 1, .right_brake = 0.5};
    bool touch = false;
    for (unsigned i = 0; i < 3*run->hz; ++i) {
        ZAG_CHECK(zag_tick(run, u));
        touch |= run->state.phase == ZAG_TOUCHDOWN;
        ZAG_CHECK(run->state.steer_rad == 0);
        for (unsigned j = 0; j < ZAIRGROUND_STRUTS; ++j)
            ZAG_CHECK(run->state.gear[j].brake_torque_nm == 0);
    }
    ZAG_CHECK(touch);
    ZAG_CHECK(zag_stopped(run));
    return zag_settled_stop(run);
}

static bool skid_ground_effect(struct zag_run *run)
{
    struct zairground_controls collective = {.rotor.collective = 0.15};
    ZAG_CHECK(zairground_step(&run->config, &collective, &run->runway, 1.0/run->hz,
                              NULL, 0, &run->state));
    ZAG_CHECK(run->state.rotor_ground_factor > 1);
    ZAG_CHECK(run->state.lift_n > run->state.free_air_lift_n);
    run->state = (struct zairground_state){
        .aircraft.pos_m.z = 21*run->config.rotor.radius,
        .aircraft.ori.w = 1,
        .phase = ZAG_AIRBORNE
    };
    ZAG_CHECK(zairground_step(&run->config, &collective, &run->runway, 1.0/run->hz,
                              NULL, 0, &run->state));
    ZAG_CHECK(run->state.wow_count == 0);
    ZAG_CHECK(run->state.rotor_ground_factor == 1);
    return true;
}

static bool alternate_layouts(void)
{
    struct zag_run run = {
        .config = zairground_reference(ZAG_TAILDRAGGER), .runway.surface = ZC_DRY, .hz = 60
    };
    ZAG_CHECK(zairground_park(&run.config, &run.runway, &run.state));
    ZAG_CHECK(run.config.gear[0].point_m.x < 0 && zag_attitude(&run).pitch > 0.02);
    ZAG_CHECK(zag_still(&run, 60));
    run.config = zairground_reference(ZAG_SKIDS);
    ZAG_CHECK(zairground_park(&run.config, &run.runway, &run.state));
    ZAG_CHECK(zag_still(&run, 60));
    ZAG_CHECK(skid_ground_effect(&run));
    return skid_touchdown(&run);
}

/* Quantize physical observables before hashing octets in little-endian order. */
static uint64_t zag_mix(uint64_t digest, int64_t quantized)
{
    uint64_t word = (uint64_t)quantized;
    for (unsigned i = 0; i < 8; ++i) {
        digest = (digest ^ (word & UINT64_C(255))) * UINT64_C(1099511628211);
        word >>= 8;
    }
    return digest;
}

static uint64_t zag_digest(uint64_t digest, const struct zag_results *m)
{
    const double observables[] = {
        m->taxi_yaw*10000, m->taxi_distance*100, m->rotation_mps*100,
        m->liftoff_m*10, m->peak_cross_track_m*100, m->boost_n,
        m->climb_m*100, m->glide_ratio*10000, m->touchdown_sink*100,
        m->peak_load_ratio*100, m->wet_m*10, m->dry_m*10
    };
    for (size_t i = 0; i < sizeof observables/sizeof observables[0]; ++i)
        digest = zag_mix(digest, llround(observables[i]));
    return digest;
}

int main(void)
{
    struct zag_results at60 = {0}, at120 = {0};
    bool pass60 = zag_scenarios(60, &at60);
    bool pass120 = zag_scenarios(120, &at120);
    bool inputs = rejected_inputs();
    bool geometry = rejected_geometry();
    bool layouts = alternate_layouts();
    if (!(pass60 && pass120 && inputs && geometry && layouts)) return 1;
    uint64_t digest = zag_digest(UINT64_C(14695981039346656037), &at60);
    digest = zag_digest(digest, &at120);
    const uint64_t golden = UINT64_C(0xeae07f1461b45b49);
    if (digest != golden) {
        fprintf(stderr, "zairground digest %016" PRIx64 " expected %016" PRIx64 "\n",
                digest, golden);
        return 1;
    }
    printf("zairground digest %016" PRIx64 "\n", digest);
    return 0;
}
