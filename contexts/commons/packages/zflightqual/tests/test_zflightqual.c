/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zflightqual/zflightqual.h"

#undef NDEBUG
#include <assert.h>
#include <math.h>
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

#define CHECK(expr) do { if (!(expr)) { \
    fprintf(stderr, "line %d failed: %s\n", __LINE__, #expr); return 1; \
} } while (0)

static int invalid_inputs(void)
{
    struct zfq_metrics m;
    unsigned char zeros[sizeof m] = {0};
    CHECK(!zfq_qualify_all(NULL));
    CHECK(!zfq_run_mission(ZFQ_CRUISE, NULL));
    for (int i = 0; i <= 5; i += 5) {
        memset(&m, 0xff, sizeof m);
        CHECK(!zfq_run_mission((enum zfq_scenario)i, &m));
        CHECK(memcmp(&m, zeros, sizeof m) == 0);
    }
    return 0;
}

static int replay(const struct zfq_report *r)
{
    for (int i = 0; i < 4; ++i) {
        struct zfq_metrics m;
        CHECK(zfq_run_mission((enum zfq_scenario)(i + 1), &m));
        CHECK(m.passed);
        CHECK(m.digest == r->missions[i].digest);
        CHECK(m.settling_s <= 40);
        CHECK(m.final_alt_err_m < 2);
        CHECK(m.final_speed_err_mps < 1.5);
        CHECK(m.final_vertical_mps < 0.1);
        printf("%d %016" PRIx64 " %a %a %a %a\n", i + 1, m.digest,
               m.max_alt_err_m, m.settling_s, m.gust_recovery_m, m.min_airspeed_mps);
    }
    return 0;
}

static int level_and_climb(const struct zfq_report *r)
{
    const struct zfq_metrics *c = &r->missions[ZFQ_CRUISE - 1];
    CHECK(c->max_alt_err_m < 2);
    CHECK(c->max_speed_err_mps < 1.5);
    CHECK(c->settling_s == 0);
    const struct zfq_metrics *h = &r->missions[ZFQ_CLIMB - 1];
    CHECK(h->max_alt_err_m == 100);
    CHECK(h->overshoot_m < 3);
    CHECK(h->max_vertical_mps < 7);
    CHECK(h->max_speed_err_mps < 2);
    CHECK(h->settling_s > 0);
    return 0;
}

static int disturbances(const struct zfq_report *r)
{
    const struct zfq_metrics *g = &r->missions[ZFQ_GUST - 1];
    CHECK(g->max_alt_err_m > 5);
    CHECK(g->max_heading_rad > 0.01);
    CHECK(g->max_bank_rad < 0.05);
    CHECK(g->final_heading_rad < 0.001);
    CHECK(g->gust_recovery_m < 1);
    CHECK(g->open_loop_err_m > 5);
    CHECK(g->open_loop_err_m > 10 * g->gust_recovery_m);
    const struct zfq_metrics *s = &r->missions[ZFQ_STALL - 1];
    CHECK(s->min_airspeed_mps > 25);
    CHECK(s->min_airspeed_mps <= 31.01);
    CHECK(s->pitch_drop_rad > 0.2);
    CHECK(s->recovery_throttle == 1);
    CHECK(s->stall_exit_s > 0);
    CHECK(s->stall_exit_s < 2);
    CHECK(s->max_alt_err_m < 60);
    return 0;
}



static int route_phases(const struct zfq_route_report *r)
{
    const enum zfq_phase expected[] = {ZFQ_PHASE_TAKEOFF_ROLL, ZFQ_PHASE_CLIMB,
        ZFQ_PHASE_CRUISE, ZFQ_PHASE_DESCENT, ZFQ_PHASE_APPROACH_FLARE,
        ZFQ_PHASE_ROLLOUT, ZFQ_PHASE_PARKED};
    CHECK(r->phase_count == sizeof expected / sizeof expected[0]);
    CHECK(r->phase_start_s[0] == 0);
    for (unsigned i = 0; i < r->phase_count; ++i) {
        CHECK(r->phases[i] == expected[i]);
        if (i > 0) CHECK(r->phase_start_s[i] > r->phase_start_s[i - 1]);
    }
    CHECK(r->duration_s == r->phase_start_s[ZFQ_PHASE_PARKED]);
    return 0;
}

static int mountain_route(void)
{
    struct zfq_route_cfg cfg;
    struct zfq_route_report r, replay;
    zfq_default_mountain_route(&cfg);
    CHECK(zfq_run_airport_to_airport(&cfg, &r));
    CHECK(route_phases(&r) == 0);
    CHECK(r.passed);
    CHECK(r.faults == 0);
    CHECK(r.takeoff_roll_m > 0 && r.takeoff_roll_m < cfg.origin.runway_length_m);
    CHECK(r.landing_roll_m > 0 && r.landing_roll_m < cfg.destination.runway_length_m);
    CHECK(r.touchdown_runway_m >= 0);
    CHECK(r.landing_roll_m + r.touchdown_runway_m < cfg.destination.runway_length_m);
    CHECK(r.min_terrain_clearance_m > 300);
    CHECK(r.touchdown_sink_mps > 0 && r.touchdown_sink_mps <= 3);
    CHECK(r.max_cruise_alt_err_m < 8 && r.max_cruise_speed_err_mps < 3);
    CHECK(r.max_cross_track_m < 70 && r.touchdown_cross_track_m < 12);
    CHECK(zfq_run_airport_to_airport(&cfg, &replay));
    CHECK(r.digest == replay.digest);
    CHECK(r.duration_s == replay.duration_s && r.touchdown_sink_mps == replay.touchdown_sink_mps);
    printf("Airport route FNV-1a-64 %016" PRIx64 "\n", r.digest);
    CHECK(r.digest == UINT64_C(0x5bcaf6fb1118c42d));
    return 0;
}

static int route_fuel(void)
{
    struct zfq_route_cfg cfg;
    struct zfq_route_report r;
    zfq_default_mountain_route(&cfg);
    CHECK(zfq_run_airport_to_airport(&cfg, &r));
    CHECK(r.fuel_remaining_kg > 0 && r.fuel_remaining_kg < cfg.initial_fuel_kg);
    CHECK(r.fuel_consumed_kg > 2.0 && r.fuel_consumed_kg < 40.0);
    CHECK(fabs(r.fuel_remaining_kg + r.fuel_consumed_kg - cfg.initial_fuel_kg) < 1e-12);
    return 0;
}

static int route_rotated(void)
{
    struct zfq_route_cfg base, rot;
    struct zfq_route_report rb, rr;
    zfq_default_mountain_route(&base);
    CHECK(zfq_run_airport_to_airport(&base, &rb));
    rot = base;
    double pi_half = acos(0.0);
    rot.origin.runway_heading_rad += pi_half;
    rot.destination.runway_heading_rad += pi_half;
    rot.destination.pos_east_m = base.origin.pos_east_m +
        (base.destination.pos_north_m - base.origin.pos_north_m);
    rot.destination.pos_north_m = base.origin.pos_north_m -
        (base.destination.pos_east_m - base.origin.pos_east_m);
    CHECK(zfq_run_airport_to_airport(&rot, &rr));
    CHECK(route_phases(&rr) == 0);
    CHECK(rr.passed && rr.faults == 0);
    CHECK(fabs(rr.duration_s - rb.duration_s) < 5.0);
    CHECK(fabs(rr.takeoff_roll_m - rb.takeoff_roll_m) < 25.0);
    CHECK(fabs(rr.min_terrain_clearance_m - rb.min_terrain_clearance_m) < 25.0);
    return 0;
}

static int route_faults(void)
{
    struct zfq_route_cfg cfg;
    struct zfq_route_report r;
    zfq_default_mountain_route(&cfg);
    cfg.origin.runway_length_m = 50;
    CHECK(zfq_run_airport_to_airport(&cfg, &r));
    CHECK(route_phases(&r) == 0);
    CHECK(!r.passed && r.faults == ZFQ_FAULT_TAKEOFF_RUNWAY);
    CHECK(r.takeoff_roll_m > cfg.origin.runway_length_m);
    zfq_default_mountain_route(&cfg);
    cfg.destination.runway_length_m = 80;
    CHECK(zfq_run_airport_to_airport(&cfg, &r));
    CHECK(route_phases(&r) == 0);
    CHECK(!r.passed && r.faults == ZFQ_FAULT_LANDING_RUNWAY);
    CHECK(r.landing_roll_m > cfg.destination.runway_length_m);
    zfq_default_mountain_route(&cfg);
    cfg.cruise_alt_m = 1500;
    CHECK(zfq_run_airport_to_airport(&cfg, &r));
    CHECK(route_phases(&r) == 0);
    CHECK(!r.passed && (r.faults & ZFQ_FAULT_TERRAIN_CLEARANCE));
    CHECK(r.min_terrain_clearance_m < cfg.terrain_clearance_min_m);
    zfq_default_mountain_route(&cfg);
    cfg.initial_fuel_kg = 0.2;
    CHECK(zfq_run_airport_to_airport(&cfg, &r));
    CHECK(!r.passed && (r.faults & (ZFQ_FAULT_FUEL | ZFQ_FAULT_INCOMPLETE)) ==
          (ZFQ_FAULT_FUEL | ZFQ_FAULT_INCOMPLETE));
    zfq_default_mountain_route(&cfg);
    cfg.terrain_clearance_min_m = 50;
    cfg.cruise_alt_m = 900;
    CHECK(zfq_run_airport_to_airport(&cfg, &r));
    CHECK(!r.passed && (r.faults & ZFQ_FAULT_TERRAIN_CONTACT));
    return 0;
}

static int rejected_route(const struct zfq_route_cfg *cfg)
{
    struct zfq_route_report r;
    const unsigned char zeros[sizeof r] = {0};
    memset(&r, 0xff, sizeof r);
    CHECK(!zfq_run_airport_to_airport(cfg, &r));
    CHECK(memcmp(&r, zeros, sizeof r) == 0);
    return 0;
}

static int invalid_route_values(void)
{
    struct zfq_route_cfg cfg;
    zfq_default_mountain_route(&cfg);
    double *fields[] = {&cfg.origin.elevation_m, &cfg.origin.runway_heading_rad,
        &cfg.origin.runway_length_m, &cfg.origin.pos_east_m, &cfg.origin.pos_north_m,
        &cfg.destination.elevation_m, &cfg.destination.runway_heading_rad,
        &cfg.destination.runway_length_m, &cfg.destination.pos_east_m, &cfg.destination.pos_north_m,
        &cfg.cruise_alt_m, &cfg.cruise_airspeed_mps, &cfg.crosswind_mps,
        &cfg.terrain_clearance_min_m, &cfg.initial_fuel_kg};
    for (size_t i = 0; i < sizeof fields / sizeof fields[0]; ++i) {
        double saved = *fields[i];
        *fields[i] = NAN;
        CHECK(rejected_route(&cfg) == 0);
        *fields[i] = INFINITY;
        CHECK(rejected_route(&cfg) == 0);
        *fields[i] = saved;
    }
    return 0;
}

static int invalid_routes(void)
{
    struct zfq_route_cfg cfg;
    zfq_default_mountain_route(NULL);
    zfq_default_mountain_route(&cfg);
    CHECK(!zfq_run_airport_to_airport(&cfg, NULL));
    CHECK(rejected_route(NULL) == 0);
    double *positive[] = {&cfg.initial_fuel_kg, &cfg.origin.runway_length_m,
                          &cfg.destination.runway_length_m, &cfg.cruise_airspeed_mps};
    for (size_t i = 0; i < sizeof positive / sizeof positive[0]; ++i) {
        double saved = *positive[i];
        *positive[i] = 0;
        CHECK(rejected_route(&cfg) == 0);
        *positive[i] = -1;
        CHECK(rejected_route(&cfg) == 0);
        *positive[i] = saved;
    }
    cfg.cruise_alt_m = cfg.destination.elevation_m + cfg.terrain_clearance_min_m - 1;
    CHECK(rejected_route(&cfg) == 0);
    zfq_default_mountain_route(&cfg);
    cfg.destination.pos_east_m = cfg.origin.pos_east_m;
    cfg.destination.pos_north_m = cfg.origin.pos_north_m;
    CHECK(rejected_route(&cfg) == 0);
    return 0;
}

int main(void)
{
    struct zfq_report r;
    CHECK(invalid_inputs() == 0);
    CHECK(zfq_qualify_all(&r));
    CHECK(r.passed);
    CHECK(replay(&r) == 0);
    CHECK(level_and_climb(&r) == 0);
    CHECK(disturbances(&r) == 0);
    printf("FNV-1a-64 %016" PRIx64 "\n", r.digest);
    CHECK(r.digest == UINT64_C(0x8ca00464e3997a34));
    CHECK(invalid_route_values() == 0);
    CHECK(invalid_routes() == 0);
    CHECK(mountain_route() == 0);
    CHECK(route_fuel() == 0);
    CHECK(route_rotated() == 0);
    CHECK(route_faults() == 0);
    return 0;
}
