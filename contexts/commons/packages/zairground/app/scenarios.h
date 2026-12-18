/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZAG_SCENARIOS_H
#define ZAG_SCENARIOS_H

#include "zairground/zairground.h"

#include <inttypes.h>
#include <math.h>
#include <stdio.h>

enum { zag_scratch_count = 64 };
static const double zag_runway_length = 1500;

struct zag_run {
    struct zairground_config config;
    struct zairground_runway runway;
    struct zairground_state state;
    zp_station scratch[zag_scratch_count];
    unsigned hz;
};

struct zag_attitude { double pitch, bank, yaw; };

struct zag_results {
    double taxi_yaw, taxi_distance, taxi_stop_mps;
    double rotation_mps, liftoff_m, peak_cross_track_m, boost_n, climb_m;
    double glide_ratio, touchdown_sink, peak_load_ratio, wet_m, dry_m;
    double wet_stop_mps, dry_stop_mps;
};

#define ZAG_CHECK(test) do { \
    if (!(test)) { \
        fprintf(stderr, "%s:%d: %s failed\n", __func__, __LINE__, #test); \
        return false; \
    } \
} while (0)

static double zag_clamp(double x)
{
    return fmax(-1, fmin(1, x));
}

static double zag_groundspeed(const struct zag_run *run)
{
    struct zair_vec3 v = run->state.aircraft.vel_mps;
    return hypot(v.x, v.y);
}

static struct zag_attitude zag_attitude(const struct zag_run *run)
{
    struct zair_quat q = run->state.aircraft.ori;
    return (struct zag_attitude){
        .pitch = asin(2 * (q.x*q.z - q.w*q.y)),
        .bank = atan2(2 * (q.w*q.x + q.y*q.z), 1 - 2 * (q.x*q.x + q.y*q.y)),
        .yaw = atan2(2 * (q.w*q.z + q.x*q.y), 1 - 2 * (q.y*q.y + q.z*q.z))
    };
}

static bool zag_tick(struct zag_run *run, struct zairground_controls input)
{
    return zairground_step(&run->config, &input, &run->runway, 1.0/run->hz,
                           run->scratch, zag_scratch_count, &run->state);
}

static bool zag_stopped(const struct zag_run *run)
{
    return zag_groundspeed(run) <= 0.05 && run->state.wow_count == ZAIRGROUND_STRUTS;
}

static bool zag_still(struct zag_run *run, unsigned ticks)
{
    struct zair_vec3 start = run->state.aircraft.pos_m;
    struct zairground_controls u = {.parking_brake = true};
    for (unsigned i = 0; i < ticks; ++i) {
        ZAG_CHECK(zag_tick(run, u));
        ZAG_CHECK(run->state.wow_count == ZAIRGROUND_STRUTS);
        ZAG_CHECK(run->state.phase == ZAG_PARKED);
    }
    struct zair_vec3 end = run->state.aircraft.pos_m;
    ZAG_CHECK(hypot(end.x - start.x, end.y - start.y) < 1e-8);
    if (fabs(end.z - start.z) >= 1e-8)
        fprintf(stderr, "parked strut settling %.12g m\n", end.z - start.z);
    ZAG_CHECK(fabs(end.z - start.z) < 1e-8);
    ZAG_CHECK(zag_groundspeed(run) < 1e-8);
    return true;
}

static bool zag_settled_stop(struct zag_run *run)
{
    struct zairground_controls u = {.parking_brake = true};
    for (unsigned i = 0; i < 10*run->hz; ++i)
        ZAG_CHECK(zag_tick(run, u));
    return zag_still(run, 60);
}

static bool zag_parked_taxi(struct zag_run *run, struct zag_results *m)
{
    ZAG_CHECK(zairground_park(&run->config, &run->runway, &run->state));
    ZAG_CHECK(zag_still(run, 60));
    struct zairground_controls u = {.flight.throttle = 0.28};
    for (unsigned i = 0; i < 5*run->hz; ++i) {
        ZAG_CHECK(zag_tick(run, u));
        ZAG_CHECK(run->state.phase == ZAG_TAXI);
    }
    u.steer = 0.45;
    u.left_brake = 0.19;
    bool brake_bias = false;
    for (unsigned i = 0; i < 3*run->hz; ++i) {
        double prev = zag_attitude(run).yaw;
        ZAG_CHECK(zag_tick(run, u));
        ZAG_CHECK(run->state.wow_count == ZAIRGROUND_STRUTS);
        ZAG_CHECK(fabs(remainder(zag_attitude(run).yaw - prev, 2*acos(-1.0)))
                  < 1.2/run->hz);
        brake_bias |= run->state.gear[1].brake_torque_nm > run->state.gear[2].brake_torque_nm;
    }
    m->taxi_yaw = zag_attitude(run).yaw;
    m->taxi_distance = hypot(run->state.aircraft.pos_m.x, run->state.aircraft.pos_m.y);
    u = (struct zairground_controls){.left_brake = 1, .right_brake = 1};
    for (unsigned i = 0; i < 10*run->hz && !zag_stopped(run); ++i)
        ZAG_CHECK(zag_tick(run, u));
    m->taxi_stop_mps = zag_groundspeed(run);
    ZAG_CHECK(brake_bias);
    ZAG_CHECK(m->taxi_yaw > 0.08);
    ZAG_CHECK(m->taxi_distance > 5);
    ZAG_CHECK(zag_stopped(run));
    return zag_settled_stop(run);
}

static void zag_track(const struct zag_run *run, struct zag_attitude a,
                      struct zairground_controls *u)
{
    struct zair_state s = run->state.aircraft;
    double target = fmax(-0.16, fmin(0.16, -0.06*s.pos_m.y - 0.12*s.vel_mps.y));
    u->steer = zag_clamp(2*(target - a.yaw) - 0.4*s.omega_rad_s.z);
    u->flight.rudder = zag_clamp(3*(target - a.yaw) - 0.7*s.omega_rad_s.z);
    u->flight.aileron = zag_clamp(-1.2*a.bank - 0.3*s.omega_rad_s.x);
}

static double zag_elevator(const struct zag_run *run, struct zag_attitude a,
                           double pitch, double bias)
{
    return zag_clamp(bias + 2*(a.pitch - pitch) - 0.35*run->state.aircraft.omega_rad_s.y);
}

static bool zag_departure_valid(const struct zag_run *run, const struct zag_results *m,
                                bool roll, bool airborne)
{
    ZAG_CHECK(roll);
    ZAG_CHECK(m->rotation_mps > 0);
    ZAG_CHECK(m->boost_n > 50);
    ZAG_CHECK(airborne);
    ZAG_CHECK(m->liftoff_m > 0 && m->liftoff_m < zag_runway_length);
    ZAG_CHECK(m->peak_cross_track_m < 8);
    ZAG_CHECK(m->climb_m > 30);
    ZAG_CHECK(run->state.wow_count == 0 && run->state.phase == ZAG_AIRBORNE);
    return true;
}

static bool zag_departure(struct zag_run *run, struct zag_results *m)
{
    run->runway.wind_mps.y = 6;
    ZAG_CHECK(zairground_park(&run->config, &run->runway, &run->state));
    bool roll = false, airborne = false;
    for (unsigned i = 0; i < 95*run->hz; ++i) {
        struct zag_attitude a = zag_attitude(run);
        struct zairground_controls u = {.flight.throttle = 1};
        zag_track(run, a, &u);
        if (run->state.airspeed_mps >= run->config.rotation_mps || airborne)
            u.flight.elevator = zag_elevator(run, a, 0.1745, -0.11);
        ZAG_CHECK(zag_tick(run, u));
        struct zairground_state *s = &run->state;
        roll |= s->phase == ZAG_TAKEOFF_ROLL;
        if (s->phase == ZAG_ROTATION && m->rotation_mps == 0)
            m->rotation_mps = s->airspeed_mps;
        if (!airborne) {
            m->peak_cross_track_m = fmax(m->peak_cross_track_m, fabs(s->aircraft.pos_m.y));
            m->boost_n = fmax(m->boost_n, s->lift_n - s->free_air_lift_n);
        }
        if (!airborne && s->wow_count == 0) {
            airborne = true;
            m->liftoff_m = s->aircraft.pos_m.x;
        }
        m->climb_m = s->aircraft.pos_m.z - run->runway.elevation_m;
        if (m->climb_m > 31) break;
    }
    return zag_departure_valid(run, m, roll, airborne);
}

static bool zag_stop(struct zag_run *run, enum zchassis_surface surface,
                     double *distance, double *stop_mps)
{
    run->runway.surface = surface;
    struct zair_vec3 origin = run->state.aircraft.pos_m;
    struct zairground_controls u = {.left_brake = 1, .right_brake = 1};
    bool rollout = false;
    for (unsigned i = 0; i < 30*run->hz && !zag_stopped(run); ++i) {
        ZAG_CHECK(zag_tick(run, u));
        rollout |= run->state.phase == ZAG_ROLLOUT_STOP;
        ZAG_CHECK(run->state.wow_count == ZAIRGROUND_STRUTS);
    }
    *distance = hypot(run->state.aircraft.pos_m.x - origin.x,
                      run->state.aircraft.pos_m.y - origin.y);
    *stop_mps = zag_groundspeed(run);
    ZAG_CHECK(rollout);
    ZAG_CHECK(zag_stopped(run));
    return zag_settled_stop(run);
}

static void zag_record_load(const struct zag_run *run, struct zag_results *m)
{
    double force = 0;
    for (unsigned i = 0; i < ZAIRGROUND_STRUTS; ++i)
        force += run->state.gear[i].normal_n;
    double weight = run->config.aircraft.dry_mass_kg * 9.80665;
    m->peak_load_ratio = fmax(m->peak_load_ratio, force/weight);
}

static bool zag_approach(struct zag_run *run, struct zag_results *m)
{
    double alpha, trim_elevator, trim_throttle;
    const double speed = 38;
    const double sink = 1.8;
    const double fuel = 1;
    ZAG_CHECK(zair_solve_level_trim(&run->config.aircraft, 10, fuel, speed,
                                   &alpha, &trim_elevator, &trim_throttle));
    double pitch = alpha - atan2(sink, speed);
    double height = 10.5 - run->config.gear[1].point_m.z;
    run->runway = (struct zairground_runway){.surface = ZC_WET};
    run->state = (struct zairground_state){
        .phase = ZAG_AIRBORNE,
        .aircraft = {
            .pos_m = {0, 0, height}, .vel_mps = {speed, 0, -sink},
            .ori = {cos(pitch/2), 0, -sin(pitch/2), 0}, .fuel_kg = fuel
        }
    };
    bool flare = false, touchdown = false;
    for (unsigned i = 0; i < 18*run->hz; ++i) {
        struct zair_state s = run->state.aircraft;
        struct zag_attitude a = zag_attitude(run);
        struct zairground_controls u = {0};
        u.flare = s.pos_m.z <= run->config.flare_height_m;
        double feedback = fmax(-0.07, fmin(0.07, 0.08*(-sink - s.vel_mps.z)));
        u.flight.elevator = zag_elevator(run, a, pitch + feedback + 0.012*u.flare, trim_elevator);
        u.flight.throttle = fmax(0, fmin(1, 0.55*trim_throttle + 0.05*(speed - s.vel_mps.x)));
        if (run->state.wow_count > 0) u.flight = (struct zair_controls){0};
        ZAG_CHECK(zag_tick(run, u));
        flare |= run->state.phase == ZAG_APPROACH_FLARE;
        zag_record_load(run, m);
        if (i == 2*run->hz) {
            double descent = height - run->state.aircraft.pos_m.z;
            m->glide_ratio = descent / run->state.aircraft.pos_m.x;
        }
        if (!touchdown && run->state.wow_count > 0) {
            touchdown = run->state.phase == ZAG_TOUCHDOWN;
            m->touchdown_sink = -s.vel_mps.z;
        }
        if (run->state.wow_count == ZAIRGROUND_STRUTS) break;
    }
    ZAG_CHECK(flare && touchdown);
    ZAG_CHECK(run->state.wow_count == ZAIRGROUND_STRUTS);
    ZAG_CHECK(m->glide_ratio > 0.02 && m->glide_ratio < 0.08);
    ZAG_CHECK(m->touchdown_sink > 1.2 && m->touchdown_sink < 1.8);
    for (unsigned i = 0; i < run->hz; ++i) {
        ZAG_CHECK(zag_tick(run, (struct zairground_controls){0}));
        ZAG_CHECK(run->state.wow_count == ZAIRGROUND_STRUTS);
        zag_record_load(run, m);
    }
    ZAG_CHECK(fabs(run->state.aircraft.vel_mps.z) < 0.35);
    ZAG_CHECK(m->peak_load_ratio > 1 && m->peak_load_ratio < 4);
    return true;
}

static bool zag_landing(struct zag_run *run, struct zag_results *m)
{
    ZAG_CHECK(zag_approach(run, m));
    struct zairground_state touchdown = run->state;
    ZAG_CHECK(zag_stop(run, ZC_WET, &m->wet_m, &m->wet_stop_mps));
    run->state = touchdown;
    ZAG_CHECK(zag_stop(run, ZC_DRY, &m->dry_m, &m->dry_stop_mps));
    ZAG_CHECK(m->wet_m > 1.15*m->dry_m);
    ZAG_CHECK(touchdown.aircraft.pos_m.x + m->wet_m < zag_runway_length);
    return true;
}

static void zag_report(unsigned hz, const struct zag_results *m)
{
    printf("%u Hz taxi        distance %.2f m, yaw %.3f rad, stopped %.4f m/s\n",
           hz, m->taxi_distance, m->taxi_yaw, m->taxi_stop_mps);
    printf("%u Hz takeoff     rotated %.2f m/s, liftoff %.2f m, cross-track %.2f m, "
           "ground-effect lift +%.1f N, climb %.2f m\n",
           hz, m->rotation_mps, m->liftoff_m, m->peak_cross_track_m, m->boost_n, m->climb_m);
    printf("%u Hz landing     glide %.2f deg, sink %.2f m/s, peak load %.2f x weight, "
           "wet %.2f m, dry %.2f m\n", hz, atan(m->glide_ratio)*180/acos(-1.0),
           m->touchdown_sink, m->peak_load_ratio, m->wet_m, m->dry_m);
}

static bool zag_scenarios(unsigned hz, struct zag_results *m)
{
    struct zag_run run = {
        .config = zairground_reference(ZAG_TRICYCLE),
        .runway.surface = ZC_DRY,
        .hz = hz
    };
    bool ok = zag_parked_taxi(&run, m);
    ok = zag_departure(&run, m) && ok;
    ok = zag_landing(&run, m) && ok;
    zag_report(hz, m);
    return ok;
}

#endif
