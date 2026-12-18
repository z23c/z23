/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zfq_airport_internal.h"

#include <string.h>

static const double gravity = 9.80665;
static const double corridor_begin = 0.40;
static const double corridor_end = 0.69;

void zfq_default_mountain_route(struct zfq_route_cfg *out)
{
    if (!out) return;
    double east = acos(0.0);
    *out = (struct zfq_route_cfg){
        .origin = {120, east, 1500, 0, 0},
        .destination = {260, east, 1600, 25000, 0},
        .cruise_alt_m = 1800, .cruise_airspeed_mps = 55,
        .crosswind_mps = 6, .terrain_clearance_min_m = 300, .initial_fuel_kg = 80
    };
}

static bool finite_values(const double *values, size_t count)
{
    for (size_t i = 0; i < count; ++i)
        if (!isfinite(values[i])) return false;
    return true;
}

static bool valid_airport(const struct zfq_airport *a)
{
    double rho, temp;
    const double values[] = {a->runway_heading_rad, a->runway_length_m,
                             a->pos_east_m, a->pos_north_m};
    return finite_values(values, sizeof values / sizeof values[0]) &&
           a->runway_length_m > 0 && zair_isa_density(a->elevation_m, &rho, &temp);
}

static bool start(struct route *r, const struct zfq_route_cfg *cfg)
{
    const double values[] = {cfg->cruise_alt_m, cfg->cruise_airspeed_mps, cfg->crosswind_mps,
                             cfg->terrain_clearance_min_m, cfg->initial_fuel_kg};
    if (!finite_values(values, sizeof values / sizeof values[0]) ||
        !valid_airport(&cfg->origin) || !valid_airport(&cfg->destination) ||
        cfg->cruise_airspeed_mps <= 0 || cfg->initial_fuel_kg <= 0 ||
        cfg->terrain_clearance_min_m < 0)
        return false;
    double high = fmax(cfg->origin.elevation_m, cfg->destination.elevation_m);
    if (cfg->cruise_alt_m - high < cfg->terrain_clearance_min_m) return false;

    double east = cfg->destination.pos_east_m - cfg->origin.pos_east_m;
    double north = cfg->destination.pos_north_m - cfg->origin.pos_north_m;
    r->length = hypot(east, north);
    if (!isfinite(r->length) || r->length == 0 || !zair_default_trainer(&r->plane)) return false;
    r->cfg = cfg;
    r->course = (struct axis){east / r->length, north / r->length};
    double h = cfg->origin.runway_heading_rad;
    r->departure = (struct axis){sin(h), cos(h)};
    h = cfg->destination.runway_heading_rad;
    r->arrival = (struct axis){sin(h), cos(h)};
    r->state.pos_m.z = cfg->origin.elevation_m;
    r->state.fuel_kg = cfg->initial_fuel_kg;
    r->descent_start = fmax(0.56 * r->length, r->length - 2300 -
                           (cfg->cruise_alt_m - cfg->destination.elevation_m - 134) / 0.193);
    r->vertical = pid(0.032, 0.010, 0.002, -0.18, 0.15);
    r->speed = pid(0.20, 0.035, 0.010, -1, 1);
    r->bank = pid(1.1, 0.05, 0.12, -1, 1);
    r->yaw = pid(2.0, 0.25, 0.10, -1, 1);
    return true;
}

static struct zair_quat runway_attitude(struct axis runway, double pitch)
{
    double half_yaw = atan2(runway.north, runway.east) / 2;
    double c = cos(pitch / 2), s = sin(pitch / 2);
    return (struct zair_quat){cos(half_yaw) * c, sin(half_yaw) * s,
                              -cos(half_yaw) * s, sin(half_yaw) * c};
}

static bool ground_step(struct route *r, struct axis runway, bool braking, double dt,
                        bool *lift_off)
{
    struct zair_state *s = &r->state;
    struct zair_controls u = {.throttle = braking ? 0 : 1};
    s->ori = runway_attitude(runway, r->rotation);
    struct zair_aero_out a;
    if (!zair_eval_aero(&r->plane, s, &u, (struct zair_vec3){0}, s->pos_m.z, &a)) return false;
    double mass = r->plane.dry_mass_kg + s->fuel_kg;
    double weight = mass * gravity;
    double normal = weight - a.lift_n - a.thrust_n * sin(r->rotation);
    double rotation_speed = sqrt(weight / (0.5 * a.density_kgm3 * r->plane.wing_area_m2 *
                                           r->plane.cl_max));
    if (braking)
        r->rotation = fmax(0, r->rotation - 0.55 * dt);
    else if (r->ground_speed >= 1.25 * rotation_speed)
        r->rotation = fmin(0.20, r->rotation + 0.16 * dt);
    double resistance = (braking ? 0.42 : 0.024) * fmax(0, normal);
    double accel = (a.thrust_n * cos(r->rotation) - a.drag_n - resistance) / mass;
    double speed = fmax(0, r->ground_speed + dt * accel);
    double elapsed = speed == 0 && accel < 0 ? fmin(dt, -r->ground_speed / accel) : dt;
    double distance = (r->ground_speed + speed) * 0.5 * elapsed;
    r->ground_speed = speed;
    s->pos_m.x += distance * runway.east;
    s->pos_m.y += distance * runway.north;
    s->vel_mps = (struct zair_vec3){speed * runway.east, speed * runway.north, 0};
    s->fuel_kg = fmax(0, s->fuel_kg - r->plane.sfc_kg_per_n_s * a.thrust_n * dt);
    s->sim_time_s += dt;
    *lift_off = !braking && normal <= 0 && r->rotation > 0;
    return true;
}

/* The ridge joins the terrain between the airport elevations with zero slope. */
static double terrain(const struct route *r, double station)
{
    double fraction = station / r->length;
    double u = smooth((fraction - 0.08) / 0.84);
    double a = r->cfg->origin.elevation_m, b = r->cfg->destination.elevation_m;
    double base = a + (b - a) * u;
    double ridge = (fraction - corridor_begin) / (corridor_end - corridor_begin);
    double bump = sin(acos(-1) * clamp(ridge, 0, 1));
    return base + fmax(0, 1250 - base) * bump * bump;
}

static void enter(struct route *r, struct zfq_route_report *m, enum zfq_phase phase,
                  double when)
{
    r->phase = phase;
    m->phases[m->phase_count] = phase;
    m->phase_start_s[m->phase_count++] = when;
}

static bool touchdown(struct route *r, struct zfq_route_report *m, struct zair_state old)
{
    const struct zfq_airport *a = &r->cfg->destination;
    struct zair_state *s = &r->state;
    double dz = old.pos_m.z - s->pos_m.z;
    /* At sea level the integrator can clamp before exposing contact velocity. */
    bool clamped = s->pos_m.z == 0 && s->vel_mps.z == 0;
    if (clamped) dz = -old.vel_mps.z * zfq_dt;
    double t = dz > 0 ? clamp((old.pos_m.z - a->elevation_m) / dz, 0, 1) : 1;
    s->pos_m.x = old.pos_m.x + t * (s->pos_m.x - old.pos_m.x);
    s->pos_m.y = old.pos_m.y + t * (s->pos_m.y - old.pos_m.y);
    s->pos_m.z = a->elevation_m;
    double east = s->pos_m.x - (a->pos_east_m - r->cfg->origin.pos_east_m);
    double north = s->pos_m.y - (a->pos_north_m - r->cfg->origin.pos_north_m);
    m->touchdown_runway_m = along(r->arrival, east, north);
    m->touchdown_cross_track_m = fabs(lateral(r->arrival, east, north));
    double sink = clamped ? old.vel_mps.z : old.vel_mps.z + t * (s->vel_mps.z - old.vel_mps.z);
    m->touchdown_sink_mps = fmax(0, -sink);
    double vx = old.vel_mps.x + t * (s->vel_mps.x - old.vel_mps.x);
    double vy = old.vel_mps.y + t * (s->vel_mps.y - old.vel_mps.y);
    double forward = along(r->arrival, vx, vy);
    double side = lateral(r->arrival, vx, vy);
    double turn = 2 * acos(-1);
    double start_heading = attitude(old.ori).heading;
    double heading = start_heading + t * remainder(attitude(s->ori).heading - start_heading, turn);
    double yaw_error = remainder(heading - atan2(r->arrival.north, r->arrival.east), turn);
    if (m->touchdown_runway_m < 0 || m->touchdown_cross_track_m > 12 ||
        fabs(atan2(side, forward)) > 0.21 || fabs(yaw_error) > 0.21)
        m->faults |= ZFQ_FAULT_LANDING_RUNWAY;
    if (m->touchdown_sink_mps > 3) m->faults |= ZFQ_FAULT_HARD_TOUCHDOWN;
    r->ground_speed = fmax(0, forward);
    r->rotation = clamp(attitude(s->ori).pitch, 0, 0.20);
    s->vel_mps = (struct zair_vec3){r->ground_speed * r->arrival.east,
                                   r->ground_speed * r->arrival.north, 0};
    s->fuel_kg = old.fuel_kg + t * (s->fuel_kg - old.fuel_kg);
    s->sim_time_s = (r->tick + t) * zfq_dt;
    enter(r, m, ZFQ_PHASE_ROLLOUT, (r->tick + t) * zfq_dt);
    double dt = (1 - t) * zfq_dt;
    bool lift_off;
    struct zair_vec3 contact = s->pos_m;
    if (!ground_step(r, r->arrival, true, dt, &lift_off)) return false;
    m->landing_roll_m = along(r->arrival, s->pos_m.x - contact.x, s->pos_m.y - contact.y);
    return true;
}

static void advance_air(struct route *r, struct zfq_route_report *m, double station,
                        struct zair_aero_out sample, struct zair_state old)
{
    double altitude_error = fabs(old.pos_m.z - r->cfg->cruise_alt_m);
    double speed_error = fabs(sample.airspeed_mps - r->cfg->cruise_airspeed_mps);
    double remaining = r->length - station;
    double height = r->state.pos_m.z - r->cfg->destination.elevation_m;
    double time = (r->tick + 1) * zfq_dt;
    switch (r->phase) {
    case ZFQ_PHASE_CLIMB:
        if ((altitude_error < 5 && speed_error < 2 && fabs(old.vel_mps.z) < 1) ||
            station >= r->descent_start)
            enter(r, m, ZFQ_PHASE_CRUISE, time);
        break;
    case ZFQ_PHASE_CRUISE:
        m->max_cruise_alt_err_m = fmax(m->max_cruise_alt_err_m, altitude_error);
        m->max_cruise_speed_err_mps = fmax(m->max_cruise_speed_err_mps, speed_error);
        m->max_cross_track_m = fmax(m->max_cross_track_m,
                                   fabs(lateral(r->course, old.pos_m.x, old.pos_m.y)));
        if (station >= r->descent_start) enter(r, m, ZFQ_PHASE_DESCENT, time);
        break;
    case ZFQ_PHASE_DESCENT:
        if (remaining < 2400 && height < 145)
            enter(r, m, ZFQ_PHASE_APPROACH_FLARE, time);
        break;
    default:
        break;
    }
}

static bool step_air(struct route *r, struct zfq_route_report *m)
{
    struct zair_state old = r->state;
    double station = along(r->course, old.pos_m.x, old.pos_m.y);
    double ground = terrain(r, station);
    bool landing = r->phase >= ZFQ_PHASE_DESCENT && station >= corridor_end * r->length;
    /* Leave room below the landing surface to sample the contact velocity. */
    double floor = landing ? fmax(0, r->cfg->destination.elevation_m - 2) : ground;
    struct zair_aero_out sample;
    if (!zfq_fly_step(r, station, floor, &sample)) return false;
    double next = along(r->course, r->state.pos_m.x, r->state.pos_m.y);
    double fraction = next / r->length;
    double surface = terrain(r, next);
    double clearance = r->state.pos_m.z - surface;
    if (fraction >= corridor_begin && fraction <= corridor_end)
        m->min_terrain_clearance_m = fmin(m->min_terrain_clearance_m, clearance);
    if ((!landing || surface > r->cfg->destination.elevation_m) &&
        (clearance < 0 || (clearance == 0 && r->state.vel_mps.z <= 0))) {
        m->faults |= ZFQ_FAULT_TERRAIN_CONTACT;
        return true;
    }
    if (landing && r->state.pos_m.z <= r->cfg->destination.elevation_m) {
        if (r->phase == ZFQ_PHASE_APPROACH_FLARE) return touchdown(r, m, old);
        m->faults |= ZFQ_FAULT_TERRAIN_CONTACT;
    }
    advance_air(r, m, next, sample, old);
    return true;
}

static bool step_ground(struct route *r, struct zfq_route_report *m)
{
    bool lift_off;
    bool braking = r->phase == ZFQ_PHASE_ROLLOUT;
    const struct zfq_airport *end = &r->cfg->destination;
    struct zair_vec3 old = r->state.pos_m;
    if (!ground_step(r, braking ? r->arrival : r->departure, braking, zfq_dt, &lift_off))
        return false;
    struct zair_vec3 pos = r->state.pos_m;
    double time = (r->tick + 1) * zfq_dt;
    if (braking) {
        m->landing_roll_m += along(r->arrival, pos.x - old.x, pos.y - old.y);
        if (m->touchdown_runway_m + m->landing_roll_m >= end->runway_length_m ||
            m->landing_roll_m >= end->runway_length_m)
            m->faults |= ZFQ_FAULT_LANDING_RUNWAY;
        if (r->ground_speed == 0) enter(r, m, ZFQ_PHASE_PARKED, time);
    } else {
        m->takeoff_roll_m = along(r->departure, pos.x, pos.y);
        if (m->takeoff_roll_m >= r->cfg->origin.runway_length_m)
            m->faults |= ZFQ_FAULT_TAKEOFF_RUNWAY;
        if (lift_off) enter(r, m, ZFQ_PHASE_CLIMB, time);
    }
    return true;
}

static bool hash_state(struct zfq_route_report *m, const struct route *r)
{
    const struct zair_state *s = &r->state;
    const double values[] = {s->pos_m.x, s->pos_m.y, s->pos_m.z, s->vel_mps.x,
                             s->vel_mps.y, s->vel_mps.z, s->ori.w, s->ori.x, s->ori.y,
                             s->ori.z, s->fuel_kg};
    m->digest = mix(m->digest, r->phase);
    for (size_t i = 0; i < sizeof values / sizeof values[0]; ++i) {
        if (!(fabs(values[i]) < 1e12)) return false;
        m->digest = mix(m->digest, (uint64_t)llround(values[i] * 1000));
    }
    return true;
}

static void finish(const struct route *r, struct zfq_route_report *m)
{
    if (r->phase != ZFQ_PHASE_PARKED) m->faults |= ZFQ_FAULT_INCOMPLETE;
    if (m->min_terrain_clearance_m == INFINITY) m->min_terrain_clearance_m = 0;
    if (m->min_terrain_clearance_m < r->cfg->terrain_clearance_min_m)
        m->faults |= ZFQ_FAULT_TERRAIN_CLEARANCE;
    if (m->max_cruise_alt_err_m >= 8 || m->max_cruise_speed_err_mps >= 3 ||
        m->max_cross_track_m >= 70 || (m->phase_count > ZFQ_PHASE_DESCENT &&
        m->phase_start_s[ZFQ_PHASE_DESCENT] - m->phase_start_s[ZFQ_PHASE_CRUISE] < 5))
        m->faults |= ZFQ_FAULT_CRUISE_TRACKING;
    m->fuel_remaining_kg = r->state.fuel_kg;
    m->fuel_consumed_kg = r->cfg->initial_fuel_kg - m->fuel_remaining_kg;
    if (m->fuel_remaining_kg <= 0 || m->fuel_consumed_kg <= 0) m->faults |= ZFQ_FAULT_FUEL;
    m->duration_s = r->tick * zfq_dt;
    m->passed = m->faults == 0;
    m->digest = mix(m->digest, m->faults);
}

bool zfq_run_airport_to_airport(const struct zfq_route_cfg *cfg, struct zfq_route_report *out)
{
    if (!out) return false;
    memset(out, 0, sizeof *out);
    struct route r = {0};
    if (!cfg || !start(&r, cfg)) return false;
    struct zfq_route_report result = {
        .min_terrain_clearance_m = INFINITY, .digest = UINT64_C(14695981039346656037)
    };
    r.state.ori = runway_attitude(r.departure, 0);
    enter(&r, &result, ZFQ_PHASE_TAKEOFF_ROLL, 0);
    if (!hash_state(&result, &r)) return false;
    while (r.tick < 1800 * ZFQ_HZ && r.phase != ZFQ_PHASE_PARKED &&
           r.state.fuel_kg > 0 && !(result.faults & ZFQ_FAULT_TERRAIN_CONTACT)) {
        bool on_ground = r.phase == ZFQ_PHASE_TAKEOFF_ROLL || r.phase == ZFQ_PHASE_ROLLOUT;
        if (!(on_ground ? step_ground(&r, &result) : step_air(&r, &result))) return false;
        ++r.tick;
        if (!hash_state(&result, &r)) return false;
    }
    finish(&r, &result);
    *out = result;
    return true;
}
