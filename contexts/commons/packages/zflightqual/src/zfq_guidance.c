/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zfq_airport_internal.h"

struct guidance {
    double airspeed, vertical, drag;
};

static struct guidance profile(const struct route *r, double remaining)
{
    double altitude = r->state.pos_m.z;
    double height = altitude - r->cfg->destination.elevation_m;
    double cruise = r->cfg->cruise_airspeed_mps;
    double approach = fmin(cruise, 43);
    double final_leg = fmax(0, remaining + 160);
    double ground_speed = hypot(r->state.vel_mps.x, r->state.vel_mps.y);
    double path = 0.058 * final_leg;
    if (r->phase == ZFQ_PHASE_APPROACH_FLARE) {
        double descent = -0.058 * ground_speed + 0.18 * (path - height);
        /* Round out progressively as the wheels approach the surface. */
        double flare = 0.85 + 0.11 * fmax(0, height);
        return (struct guidance){approach, clamp(descent, -fmin(4, flare), 1), 0.025};
    }
    if (r->phase == ZFQ_PHASE_DESCENT) {
        path += 0.135 * fmax(0, final_leg - 2300);
        double slope = final_leg > 2300 ? 0.193 : 0.058;
        double descent = -slope * ground_speed + 0.12 * (path - height);
        double blend = smooth((4500 - final_leg) / 2400);
        return (struct guidance){cruise + blend * (approach - cruise),
                                 clamp(descent, -11, 0), 0.025 + 0.065 * (1 - blend)};
    }
    double vertical = clamp(0.11 * (r->cfg->cruise_alt_m - altitude), -4, 8);
    double height_above_origin = altitude - r->cfg->origin.elevation_m;
    if (r->phase == ZFQ_PHASE_CLIMB)
        vertical = fmin(vertical, 2.5 + 5.5 * smooth(height_above_origin / 70));
    double speed = fmin(cruise, 45) + fmax(0, cruise - 45) * smooth(height_above_origin / 100);
    return (struct guidance){speed, vertical, 0};
}

static struct zair_vec3 wind_at(const struct route *r, double station)
{
    double wind = r->cfg->crosswind_mps * smooth(station / 2500) *
                  smooth((r->length - station) / 2500);
    return (struct zair_vec3){-r->course.north * wind, r->course.east * wind, 0};
}

static double desired_heading(const struct route *r, struct zair_vec3 wind,
                              double remaining, double airspeed)
{
    const struct zfq_airport *end = &r->cfg->destination;
    double east = r->state.pos_m.x;
    double north = r->state.pos_m.y;
    double x = east - (end->pos_east_m - r->cfg->origin.pos_east_m);
    double y = north - (end->pos_north_m - r->cfg->origin.pos_north_m);
    double blend = smooth((6500 - remaining) / 4000);
    double cross = (1 - blend) * lateral(r->course, east, north) +
                   blend * lateral(r->arrival, x, y);
    struct axis track = {
        (1 - blend) * r->course.east + blend * r->arrival.east,
        (1 - blend) * r->course.north + blend * r->arrival.north
    };
    double course = atan2(track.north, track.east) - atan(clamp(cross / 360, -0.9, 0.9));
    struct axis desired = {cos(course), sin(course)};
    double crab = asin(clamp(-lateral(desired, wind.x, wind.y) / fmax(airspeed, 1), -0.75, 0.75));
    return course + crab;
}

static bool controls(struct route *r, const struct zair_params *p, struct guidance g,
                     struct angles a, double heading, const struct zair_aero_out *sample,
                     struct zair_controls *u)
{
    double alpha, pitch, power;
    /* Use clean trim as feedforward. The feedback loop handles the drag device. */
    if (!zair_solve_level_trim(&r->plane, r->state.pos_m.z, r->state.fuel_kg, g.airspeed,
                               &alpha, &u->elevator, &u->throttle))
        return false;
    double error = remainder(heading - a.heading, 2 * acos(-1));
    double bank = clamp(-1.5 * (error + sample->beta_rad), -0.32, 0.32);
    if (!zct_pid_step(&r->vertical, g.vertical, r->state.vel_mps.z, zfq_dt, &pitch) ||
        !zct_pid_step(&r->speed, g.airspeed, sample->airspeed_mps, zfq_dt, &power) ||
        !zct_pid_step(&r->bank, bank, a.bank, zfq_dt, &u->aileron) ||
        !zct_pid_step(&r->yaw, 0, sample->beta_rad, zfq_dt, &u->rudder))
        return false;
    double target = alpha + atan2(g.vertical, g.airspeed) + pitch;
    target = fmin(target, a.pitch - sample->alpha_rad + 0.23);
    u->elevator = clamp(u->elevator + 1.8 * (a.pitch - target) -
                        0.28 * r->state.omega_rad_s.y, -1, 1);
    double drag_power = 0.5 * sample->density_kgm3 * g.airspeed * g.airspeed *
                        p->wing_area_m2 * g.drag / p->max_thrust_n;
    double weight = (p->dry_mass_kg + r->state.fuel_kg) * 9.80665;
    double climb_power = weight * g.vertical / (p->max_thrust_n * g.airspeed);
    u->throttle = clamp(u->throttle + drag_power + climb_power + power, 0, 1);
    return true;
}

bool zfq_fly_step(struct route *r, double station, double ground,
                  struct zair_aero_out *sample)
{
    double east = r->state.pos_m.x - r->length * r->course.east;
    double north = r->state.pos_m.y - r->length * r->course.north;
    double remaining = r->length - station;
    if (r->phase >= ZFQ_PHASE_DESCENT)
        remaining = -along(r->arrival, east, north);
    struct guidance g = profile(r, remaining);
    struct zair_params plane = r->plane;
    plane.cd0 += g.drag;
    struct zair_vec3 wind = wind_at(r, station);
    struct zair_controls u = {0};
    if (!zair_eval_aero(&plane, &r->state, &u, wind, ground, sample))
        return false;
    struct angles a = attitude(r->state.ori);
    double heading = desired_heading(r, wind, r->length - station, g.airspeed);
    return controls(r, &plane, g, a, heading, sample, &u) &&
           zair_step_rk4(&plane, &r->state, &u, wind, ground, zfq_dt);
}
