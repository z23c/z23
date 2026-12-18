/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zdrivequal/zdrivequal.h"
#include "zcamera/zcamera.h"
#include "zcollision/zcollision.h"
#include "zvehicle/zvehicle.h"

#include <math.h>
#include <string.h>

static const double dt = 1.0 / 60.0;
static const struct zveh_car_cfg car_cfg = {
    .mass = 1200, .wheelbase = 2.6, .track = 1.6,
    .max_steer = 0.55, .steer_ref = 25,
    .engine_force = 6000, .brake_force = 12000, .cornering = 48000,
    .drag = 0.4, .max_speed = 22, .spring = 30000, .damper = 3500,
    .gravity = 9.81, .travel = 0.3
};

struct drive {
    struct zveh_car car;
    struct zcam_rig rig;
    double dx, dz;
    struct zdq_report *report;
};

static struct drive start(struct zdq_report *r)
{
    return (struct drive){
        .rig = {.pos = {-6, 3, 0}, .up = {0, 1, 0}, .fov_y_rad = 1,
                .aspect = 16.f / 9.f, .near_z = 0.1f, .far_z = 300, .damping_hz = 5},
        .report = r
    };
}

/* Project the car through both matrices. It must be centered and in depth. */
static bool framed(const struct zcam_rig *rig, struct zcam_vec3 eye)
{
    struct zcam_mat4 v, p;
    if (!zcam_look_at(eye, rig->target, rig->up, &v) ||
        !zcam_perspective(rig->fov_y_rad, rig->aspect, rig->near_z, rig->far_z, &p))
        return false;
    for (int i = 0; i < 16; ++i)
        if (!isfinite(v.m[i]) || !isfinite(p.m[i])) return false;

    double view[4], clip[4] = {0};
    for (int i = 0; i < 4; ++i)
        view[i] = v.m[i] * (double)rig->target.x +
                  v.m[i + 8] * (double)rig->target.z + v.m[i + 12];
    for (int i = 0; i < 4; ++i)
        for (int j = 0; j < 4; ++j)
            clip[i] += p.m[i + 4 * j] * view[j];
    return fabs(clip[0]) < 0.001 && fabs(clip[1]) < 0.001 && fabs(clip[2]) < clip[3];
}

static bool chase(struct drive *d)
{
    const double fx = cos(d->car.yaw), fz = sin(d->car.yaw);
    struct zcam_vec3 target = {(float)d->car.pos[0], 0, (float)d->car.pos[2]};
    struct zcam_vec3 goal = {(float)(target.x - 6 * fx), 3, (float)(target.z - 6 * fz)};
    struct zcam_vec3 old = d->rig.pos, eye;
    if (!zcam_rig_step(&d->rig, goal, target, (float)dt, &eye) || !framed(&d->rig, eye))
        return false;

    double dx = eye.x - old.x, dz = eye.z - old.z;
    double jitter = hypot(dx - d->dx, dz - d->dz);
    double lag = hypot(eye.x - goal.x, eye.z - goal.z);
    double behind = (target.x - eye.x) * fx + (target.z - eye.z) * fz;
    d->dx = dx;
    d->dz = dz;
    d->report->max_cam_lag_m = fmax(d->report->max_cam_lag_m, lag);
    d->report->max_cam_jitter_m = fmax(d->report->max_cam_jitter_m, jitter);
    return eye.y == 3 && behind > 4 && lag < 1.5 && jitter < 0.025;
}

static struct zcol_aabb bounds(struct zcol_sphere s)
{
    struct zcol_vec3 c = s.center;
    float r = s.radius;
    return (struct zcol_aabb){{c.x - r, -r, c.z - r}, {c.x + r, r, c.z + r}};
}

static const struct zcol_sphere barrier = {{45, 0, 0}, 1.25f};

static bool impact(const struct drive *d)
{
    struct zcol_sphere body = {{(float)d->car.pos[0], 0, (float)d->car.pos[2]}, 1};
    struct zcol_contact c;
    return zcol_aabb_test(bounds(body), bounds(barrier), &c) &&
           zcol_sphere_test(body, barrier, &c) && c.hit;
}

static bool tick(struct drive *d, struct zveh_car_input in)
{
    if (!zveh_car_step(&d->car, &car_cfg, &in, dt)) return false;
    if (!(fabs(d->car.pos[0]) < 500 && fabs(d->car.pos[2]) < 6 &&
          fabs(d->car.yaw) < 1)) return false;
    return chase(d);
}

static double speed(const struct drive *d)
{
    return hypot(d->car.vel[0], d->car.vel[2]);
}

static bool braking(struct zdq_report *r)
{
    struct drive d = start(r);
    for (int i = 0; i < 300 && speed(&d) < 20; ++i) {
        double before = speed(&d);
        if (!tick(&d, (struct zveh_car_input){.throttle = 1}) || speed(&d) <= before)
            return false;
    }
    r->peak_speed_mps = speed(&d);
    double x = d.car.pos[0];
    for (int i = 0; i < 150; ++i) {
        double before = speed(&d);
        if (!tick(&d, (struct zveh_car_input){.brake = 1}) ||
            speed(&d) > before || d.car.vel[0] < 0) return false;
    }
    r->stopping_dist_m = d.car.pos[0] - x;
    return r->peak_speed_mps >= 20 && speed(&d) < 0.01 &&
           r->stopping_dist_m > 18 && r->stopping_dist_m < 22;
}

/* Follow a point five metres ahead, correcting both cross-track and yaw error. */
static struct zveh_car_input follow(const struct drive *d, double goal)
{
    double heading = atan2(goal - d->car.pos[2], 5);
    return (struct zveh_car_input){.throttle = (14 - speed(d)) * 0.6,
                                  .steer = 3 * (heading - d->car.yaw)};
}

static double lane(double x)
{
    return 2 * sin(x * 0.1);
}

static bool slalom(struct zdq_report *r)
{
    struct drive d = start(r);
    int gates = 0;
    for (int i = 0; i < 720 && gates < 4; ++i) {
        if (!tick(&d, follow(&d, lane(d.car.pos[0] + 5)))) return false;
        double x = d.car.pos[0], z = d.car.pos[2];
        r->slalom_err_m = fmax(r->slalom_err_m, fabs(z - lane(x)));
        if (x >= (0.5 + gates) * 31.41592653589793) {
            double center = gates % 2 == 0 ? 2 : -2;
            if (fabs(z - center) > 0.5) return false;
            ++gates;
        }
    }
    return gates == 4 && r->slalom_err_m < 0.75;
}

static bool obstacle(struct zdq_report *r, bool avoid)
{
    struct drive d = start(r);
    for (int i = 0; i < 480; ++i) {
        double range = barrier.center.x - (d.car.pos[0] + 5);
        double goal = 0;
        if (avoid && fabs(range) < 25)
            goal = 1.75 * (1 + cos(range * 0.12566370614359173));
        if (!tick(&d, follow(&d, goal))) return false;
        if (impact(&d)) {
            if (avoid) ++r->avoid_hits;
            else ++r->direct_hits;
            return !avoid;
        }
        if (d.car.pos[0] > 75) return avoid && fabs(d.car.pos[2]) < 0.25;
    }
    return false;
}

static bool camera_course(struct zdq_report *r)
{
    struct drive d = start(r);
    for (int i = 0; i < 600; ++i) {
        double goal = 3 * sin(0.07 * (d.car.pos[0] + 5));
        if (!tick(&d, follow(&d, goal))) return false;
    }
    return d.car.pos[0] > 110;
}

static uint64_t mix(uint64_t h, uint64_t word)
{
    uint8_t bytes[8];
    for (int i = 0; i < 8; ++i) {
        bytes[i] = (uint8_t)word;
        word >>= 8;
    }
    return zreplay_fnv(h, bytes, sizeof bytes);
}

static uint64_t digest(const struct zdq_report *r)
{
    uint64_t h = mix(UINT64_C(14695981039346656037), r->passed);
    const double metrics[] = {r->peak_speed_mps, r->stopping_dist_m, r->slalom_err_m,
                              r->max_cam_lag_m, r->max_cam_jitter_m};
    for (size_t i = 0; i < sizeof metrics / sizeof metrics[0]; ++i) {
        uint64_t bits;
        static_assert(sizeof bits == sizeof metrics[i]);
        memcpy(&bits, &metrics[i], sizeof bits);
        h = mix(h, bits);
    }
    return mix(mix(h, r->direct_hits), r->avoid_hits);
}

bool zdq_run_suite(uint32_t scenarios, struct zdq_report *out)
{
    if (!out) return false;
    memset(out, 0, sizeof *out);
    if (!scenarios || scenarios > ZDQ_ALL) return false;
    struct zdq_report r = {0};
    if ((scenarios & ZDQ_BRAKING) && !braking(&r)) return false;
    if ((scenarios & ZDQ_SLALOM) && !slalom(&r)) return false;
    if ((scenarios & ZDQ_OBSTACLE) && (!obstacle(&r, false) || !obstacle(&r, true)))
        return false;
    if ((scenarios & ZDQ_CHASE) && !camera_course(&r)) return false;
    r.passed = scenarios;
    r.digest = digest(&r);
    *out = r;
    return true;
}

bool zdq_qualify_all(struct zdq_report *out)
{
    return zdq_run_suite(ZDQ_ALL, out);
}
