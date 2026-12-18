/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zdrivequal/zdrivequal.h"
#include "zcamera/zcamera.h"
#include "zcollision/zcollision.h"
#include "zvehicle/zvehicle.h"

#include <float.h>
#include <math.h>
#include <string.h>

static const double pi = 3.14159265358979323846;
static const double ride_length = 0.60;
static const struct zveh_car_cfg chassis = {
    .mass = 1200, .wheelbase = 2.6, .track = 1.6,
    .max_steer = 0.55, .steer_ref = 25, .engine_force = 6600,
    .brake_force = 12000, .cornering = 46000, .drag = 0.44, .max_speed = 65,
    .spring = 34000, .damper = 3200, .gravity = 9.81, .travel = 0.32
};

struct traversal {
    struct zveh_car car;
    struct zcam_rig rig;
    double pitch, roll, pitch_rate, roll_rate, heave;
    double wheel_ground[4], camera_delta[3];
    unsigned surfaces, flight_ticks;
    bool crest_flight, crest_landed;
};

struct support {
    double force, pitch_torque, roll_torque;
};

static double square(double v) { return v * v; }

static double clamp(double v, double low, double high)
{
    return fmax(low, fmin(high, v));
}

static unsigned zone(double s)
{
    return (unsigned)(s >= 250) + (unsigned)(s >= 500) + (unsigned)(s >= 750);
}

/* s is longitudinal progress expressed on the nominal 1 km layout. */
static double centerline(double s)
{
    double t = clamp((s - 520) / 170, 0, 1);
    return 2.8 * sin(2 * pi * t) * square(sin(pi * t));
}

static double ground(double scale, double x, double z)
{
    double s = x / scale;
    if (s < 250) return 0.10 * x;

    double t = clamp((s - 250) / 16, 0, 1);
    double h = scale * (25 + 1.6 * (t - 0.5 * t * t));
    if (s < 500) {
        double crown = 0.055 * (hypot(z + 0.45, 0.35) - hypot(0.45, 0.35));
        double washboard = 0.037 * sin(2 * pi * (s - 250) / 3.7);
        return h + square(sin(pi * (s - 250) / 250)) * (washboard - crown);
    }

    t = clamp((s - 798) / 28, 0, 1);
    return h + 0.90 * square(sin(pi * t));
}

/* Query an underside sample against the solid half-space below its road height.
 * Use local coordinates so float conversion retains the clearance at elevation. */
static bool clears_road(double clearance)
{
    struct zcol_aabb road = {{-1, -1, -1}, {1, 0, 1}};
    struct zcol_aabb body = {{-0.5f, (float)clearance, -0.5f},
                            {0.5f, (float)(clearance + 0.5), 0.5f}};
    struct zcol_contact contact;
    bool overlap = zcol_aabb_test(road, body, &contact);
    return isfinite(clearance) && clearance > -0.5 && (!overlap || clearance >= 0);
}

static double wheel_height(const struct traversal *d, double scale, double a, double b)
{
    double fx = cos(d->car.yaw), fz = sin(d->car.yaw);
    return ground(scale, d->car.pos[0] + a * fx - b * fz, d->car.pos[2] + a * fz + b * fx);
}

static const double axle_sign[] = {0.5, 0.5, -0.5, -0.5};
static const double track_sign[] = {0.5, -0.5, 0.5, -0.5};

static struct support suspension(struct traversal *d, double scale, double dt)
{
    struct support load = {0};
    for (unsigned i = 0; i < 4; ++i) {
        double a = axle_sign[i] * chassis.wheelbase, b = track_sign[i] * chassis.track;
        double h = wheel_height(d, scale, a, b);
        double mount = d->car.pos[1] + a * d->pitch + b * d->roll;
        double compression = ride_length + h - mount;
        double rate = (h - d->wheel_ground[i]) / dt
                    - d->heave - a * d->pitch_rate - b * d->roll_rate;
        d->wheel_ground[i] = h;
        double spring_deflection = compression + 2 * fmax(0, compression - chassis.travel);
        double force = compression > 0
            ? fmax(0, chassis.spring * spring_deflection + chassis.damper * rate) : 0;
        load.force += force;
        load.pitch_torque += a * force;
        load.roll_torque += b * force;
    }
    return load;
}

static bool clear_underbody(const struct traversal *d, double scale)
{
    double bottom = d->car.pos[1] - 0.26;
    if (!clears_road(bottom - wheel_height(d, scale, 0, 0))) return false;
    for (unsigned i = 0; i < 4; ++i) {
        double a = axle_sign[i] * chassis.wheelbase, b = track_sign[i] * chassis.track;
        if (!clears_road(bottom + a * d->pitch + b * d->roll - wheel_height(d, scale, a, b)))
            return false;
    }
    return true;
}

static void vertical(struct traversal *d, struct support load, double s, double dt,
                     struct zdq_terrain_report *r)
{
    double g = load.force / (chassis.mass * chassis.gravity);
    d->heave += (g - 1) * chassis.gravity * dt;
    d->car.pos[1] += d->heave * dt;
    d->pitch_rate += load.pitch_torque / 1750 * dt;
    d->roll_rate += load.roll_torque / 520 * dt;
    d->pitch += d->pitch_rate * dt;
    d->roll += d->roll_rate * dt;

    if (load.force == 0) {
        if (d->flight_ticks == 0) d->crest_flight = s >= 798 && s < 826;
        ++d->flight_ticks;
        ++r->airborne_ticks;
    } else {
        if (d->crest_flight && s < 850) d->crest_landed = true;
        if (d->flight_ticks * dt > 0.65) r->fault_flags |= ZDQ_TERRAIN_LANDING;
        d->flight_ticks = 0;
        d->crest_flight = false;
    }
    r->peak_vertical_g = fmax(r->peak_vertical_g, g);
    r->max_pitch_rad = fmax(r->max_pitch_rad, fabs(d->pitch));
    r->max_roll_rad = fmax(r->max_roll_rad, fabs(d->roll));
}

static double speed(const struct traversal *d)
{
    return hypot(d->car.vel[0], d->car.vel[2]);
}

static double slip(const struct zveh_car *car)
{
    return car->vel[2] * cos(car->yaw) - car->vel[0] * sin(car->yaw);
}

static double desired_speed(const struct zdq_terrain_cfg *c, double x, double s, double v)
{
    double wet = square(sin(pi * clamp((s - 455) / 270, 0, 1)));
    double cruise = c->target_speed_mps * (1 - 0.44 * wet);
    /* Allow for the speed controller's response time on the braking approach. */
    double remaining = fmax(0, (c->course_length_m - x) + 0.75 - 0.55 * v);
    return fmin(cruise, fmin(sqrt(5 * remaining), 2 * remaining));
}

static struct zveh_car_input controls(const struct traversal *d,
                                      const struct zdq_terrain_cfg *c, double budget,
                                      double grade_accel, double scale,
                                      struct zdq_terrain_report *r)
{
    double x = d->car.pos[0], z = d->car.pos[2], v = speed(d);
    double look = 4 + 0.24 * v;
    double offset = centerline((x + look) / scale) - z;
    double angle = remainder(atan2(offset, look) - d->car.yaw, 2 * pi);
    double curvature = 2 * sin(angle) / hypot(look, offset);
    double lateral = v * v * curvature;
    double demand = (desired_speed(c, x, x / scale, v) - v) * 1.8
                    - grade_accel + chassis.drag * v * v / chassis.mass;
    if (zone(x / scale) == 2 && fabs(lateral) > budget + 0.25)
        r->fault_flags |= ZDQ_TERRAIN_GRIP;
    lateral = clamp(lateral, -budget, budget);
    double longitudinal = sqrt(fmax(0, square(budget) - square(lateral)));
    double drive = clamp(demand, -longitudinal, longitudinal) * chassis.mass;
    double steer = atan(chassis.wheelbase * lateral / fmax(1, v * v))
                 * (1 + v / chassis.steer_ref) / chassis.max_steer;
    return (struct zveh_car_input){fmax(0, drive) / chassis.engine_force,
                                  steer, fmax(0, -drive) / chassis.brake_force};
}

static bool planar(struct traversal *d, const struct zdq_terrain_cfg *c,
                   double scale, struct support load, struct zdq_terrain_report *r)
{
    double x = d->car.pos[0], z = d->car.pos[2];
    const double grip[] = {c->asphalt_mu, c->gravel_mu, c->wet_mu, c->crest_mu};
    double normal = fmin(load.force / chassis.mass, 1.2 * chassis.gravity);
    double budget = fmin(grip[zone(x / scale)], 4) * normal;
    double gx = (ground(scale, x - 0.05, z) - ground(scale, x + 0.05, z)) * 10;
    double gz = (ground(scale, x, z - 0.05) - ground(scale, x, z + 0.05)) * 10;
    double slope_accel = gx * normal;
    struct zveh_car_input in = controls(d, c, budget, slope_accel, scale, r);
    d->car.vel[0] += slope_accel * c->dt;
    d->car.vel[2] += gz * normal * c->dt;
    struct zveh_car_cfg tires = chassis;
    double drive = fmin(in.throttle, 1) * chassis.engine_force;
    double brake = fmin(in.brake, 1) * chassis.brake_force;
    double lateral = sqrt(fmax(0, square(budget) - square((drive + brake) / chassis.mass)));
    tires.cornering = fmin(tires.cornering, chassis.mass * lateral / fmax(0.01, fabs(slip(&d->car))));
    return zveh_car_step(&d->car, &tires, &in, c->dt);
}

static bool camera(struct traversal *d, double dt, struct zdq_terrain_report *r)
{
    struct zcam_vec3 target = {(float)d->car.pos[0], (float)d->car.pos[1],
                              (float)d->car.pos[2]};
    struct zcam_vec3 goal = {(float)(target.x - 6 * cos(d->car.yaw)), target.y + 3,
                            (float)(target.z - 6 * sin(d->car.yaw))};
    struct zcam_vec3 eye, old = d->rig.pos;
    if (!zcam_rig_step(&d->rig, goal, target, (float)dt, &eye)) return false;
    double delta[] = {(double)eye.x - old.x, (double)eye.y - old.y, (double)eye.z - old.z};
    double jitter2 = 0;
    for (unsigned i = 0; i < 3; ++i) {
        jitter2 += square(delta[i] - d->camera_delta[i]);
        d->camera_delta[i] = delta[i];
    }
    double lag = hypot((double)eye.x - goal.x,
                       hypot((double)eye.y - goal.y, (double)eye.z - goal.z));
    r->max_cam_lag_m = fmax(r->max_cam_lag_m, lag);
    r->max_cam_jitter_m = fmax(r->max_cam_jitter_m, sqrt(jitter2));
    return true;
}

static bool stopped(const struct traversal *d, const struct zdq_terrain_cfg *c)
{
    double x = d->car.pos[0] - c->course_length_m, z = d->car.pos[2];
    return x >= 0 && x <= 2 && fabs(z) <= 0.5 && speed(d) < 0.25;
}

static bool advance(struct traversal *d, const struct zdq_terrain_cfg *c,
                    double scale, struct zdq_terrain_report *r)
{
    double x = d->car.pos[0], z = d->car.pos[2];
    double vx = d->car.vel[0], vz = d->car.vel[2], yaw = d->car.yaw;
    struct support load = suspension(d, scale, c->dt);
    if (!planar(d, c, scale, load, r)) return false;
    /* The horizontal contact force acts below the center of mass. */
    double tx = (d->car.vel[0] - vx) * chassis.mass * 0.26 / c->dt;
    double tz = (d->car.vel[2] - vz) * chassis.mass * 0.26 / c->dt;
    if (load.force > 0) {
        load.pitch_torque += tx * cos(yaw) + tz * sin(yaw);
        load.roll_torque += tz * cos(yaw) - tx * sin(yaw);
    }
    vertical(d, load, x / scale, c->dt, r);
    double nx = d->car.pos[0], nz = d->car.pos[2];
    double h = ground(scale, nx, nz);
    if (!clear_underbody(d, scale))
        r->fault_flags |= ZDQ_TERRAIN_PENETRATION;
    r->distance_traveled_m += hypot(nx - x, nz - z);
    r->elevation_gain_m += fmax(0, h - ground(scale, x, z));
    r->final_stop_speed_mps = speed(d);
    if (r->final_stop_speed_mps > 2 && fabs(slip(&d->car)) > 0.30 * r->final_stop_speed_mps)
        r->fault_flags |= ZDQ_TERRAIN_GRIP;
    r->peak_speed_mps = fmax(r->peak_speed_mps, r->final_stop_speed_mps);
    r->max_lateral_err_m = fmax(r->max_lateral_err_m, fabs(nz - centerline(nx / scale)));
    d->surfaces |= 1u << zone(nx / scale);
    if (!camera(d, c->dt, r)) r->fault_flags |= ZDQ_TERRAIN_CAMERA;
    return true;
}

static uint64_t terrain_digest(const struct zdq_terrain_report *r)
{
    const double metrics[] = {
        r->distance_traveled_m, r->elevation_gain_m, r->peak_speed_mps,
        r->max_pitch_rad, r->max_roll_rad, r->max_lateral_err_m, r->airborne_ticks,
        r->peak_vertical_g, r->max_cam_lag_m, r->max_cam_jitter_m, r->final_stop_speed_mps,
        r->surface_transitions, r->fault_flags, r->passed
    };
    uint64_t hash = UINT64_C(14695981039346656037);
    for (size_t i = 0; i < sizeof metrics / sizeof metrics[0]; ++i) {
        uint64_t word;
        uint8_t bytes[8];
        static_assert(sizeof word == sizeof metrics[i]);
        memcpy(&word, &metrics[i], sizeof word);
        for (unsigned j = 0; j < sizeof bytes; ++j) {
            bytes[j] = (uint8_t)word;
            word >>= 8;
        }
        hash = zreplay_fnv(hash, bytes, sizeof bytes);
    }
    return hash;
}

void zdq_default_terrain_cfg(struct zdq_terrain_cfg *out)
{
    if (out) *out = (struct zdq_terrain_cfg){
        .course_length_m = 1000, .target_speed_mps = 22, .dt = 1.0 / 60.0,
        .asphalt_mu = 0.95, .gravel_mu = 0.62, .wet_mu = 0.48, .crest_mu = 0.9
    };
}

static bool valid(const struct zdq_terrain_cfg *c)
{
    if (!c) return false;
    const double values[] = {c->course_length_m, c->target_speed_mps, c->dt,
                             c->asphalt_mu, c->gravel_mu, c->wet_mu, c->crest_mu};
    for (size_t i = 0; i < sizeof values / sizeof values[0]; ++i)
        if (!isfinite(values[i]) || values[i] < 0) return false;
    return c->course_length_m > 0 && c->target_speed_mps > 0
        && c->dt >= 0.001 && c->dt <= 1.0 / 30;
}

static void finish(struct traversal *d, const struct zdq_terrain_cfg *c,
                   struct zdq_terrain_report *r)
{
    for (unsigned i = 1; i < 4; ++i)
        r->surface_transitions += (d->surfaces >> i) & 1u;
    if (!(r->max_roll_rad < 0.65 && r->max_pitch_rad < 0.45))
        r->fault_flags |= ZDQ_TERRAIN_ATTITUDE;
    if (!d->crest_landed || r->peak_vertical_g > 3.5)
        r->fault_flags |= ZDQ_TERRAIN_LANDING;
    if (r->max_lateral_err_m > 0.75) r->fault_flags |= ZDQ_TERRAIN_LINE;
    if (r->max_cam_lag_m > 2 || r->max_cam_jitter_m > 0.09)
        r->fault_flags |= ZDQ_TERRAIN_CAMERA;
    if (!stopped(d, c) || r->surface_transitions != 3)
        r->fault_flags |= ZDQ_TERRAIN_FINISH;
    r->passed = r->fault_flags == 0;
    r->digest = terrain_digest(r);
}

bool zdq_run_terrain_traversal(const struct zdq_terrain_cfg *cfg,
                               struct zdq_terrain_report *out)
{
    if (!out) return false;
    memset(out, 0, sizeof *out);
    if (!valid(cfg)) return false;

    double rest = ride_length - chassis.mass * chassis.gravity / (4 * chassis.spring);
    struct traversal d = {
        .car.pos = {0, rest, 0}, .pitch = 0.1, .surfaces = 1,
        .rig = {.pos = {-6, (float)rest + 3, 0}, .up = {0, 1, 0},
                .fov_y_rad = 1, .aspect = 16.f / 9.f, .near_z = 0.1f,
                .far_z = 300, .damping_hz = 5}
    };
    double scale = fmax(DBL_MIN, cfg->course_length_m / 1000);
    for (unsigned i = 0; i < 4; ++i)
        d.wheel_ground[i] = wheel_height(&d, scale, axle_sign[i] * chassis.wheelbase,
                                        track_sign[i] * chassis.track);
    for (unsigned i = 0; i < 180000; ++i) {
        if (!advance(&d, cfg, scale, out)) {
            out->fault_flags |= ZDQ_TERRAIN_STEP;
            break;
        }
        if (stopped(&d, cfg) || d.car.pos[0] - cfg->course_length_m > 2 ||
            out->max_lateral_err_m > 6 || out->max_roll_rad >= 0.65) break;
    }
    finish(&d, cfg, out);
    return true;
}
