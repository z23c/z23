/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zwc_internal.h"
#include <math.h>

static double zwc_clamp(double x, double lo, double hi)
{
    return x < lo ? lo : (x > hi ? hi : x);
}

void zwc_write_loads(struct zwc_vehicle *v);

static int wheel_count(const struct zwc_vehicle *v)
{
    int n = 0;
    for (int i = 0; i < ZWC_WHEELS; ++i)
        n += v->wheel[i].grounded ? 1 : 0;
    return n;
}

static unsigned char majority(const struct zwc_vehicle *v)
{
    int count[4] = {0};
    int best = 0;
    for (int i = 0; i < ZWC_WHEELS; ++i) {
        unsigned char s = v->wheel[i].surface;
        if (v->wheel[i].grounded && s <= ZC_ICE) count[s]++;
    }
    for (int s = 1; s < 4; ++s)
        if (count[s] > count[best]) best = s;
    return (unsigned char)best;
}

static void align(struct zwc_vehicle *v)
{
    double hf = 0.5 * (v->wheel[ZWC_FL].height + v->wheel[ZWC_FR].height);
    double hr = 0.5 * (v->wheel[ZWC_RL].height + v->wheel[ZWC_RR].height);
    double hl = 0.5 * (v->wheel[ZWC_FL].height + v->wheel[ZWC_RL].height);
    double hs = 0.5 * (v->wheel[ZWC_FR].height + v->wheel[ZWC_RR].height);
    v->chassis.pitch = zwc_clamp(atan2(hf - hr, v->car.wheelbase), -1, 1);
    v->chassis.roll = zwc_clamp(atan2(hl - hs, v->car.track), -1, 1);
    v->chassis.pitch_rate = 0;
    v->chassis.roll_rate = 0;
}

static void contact_moment(struct zwc_vehicle *v, double dt)
{
    double pitch_m = 0, roll_m = 0;
    int n = 0;
    for (int i = 0; i < ZWC_WHEELS; ++i) {
        double bx, by;
        if (!v->wheel[i].grounded) continue;
        zwc_anchor(&v->car, i, &bx, &by);
        pitch_m += bx * v->wheel[i].load;
        roll_m += by * v->wheel[i].load;
        n++;
    }
    if (n == 0 || n == ZWC_WHEELS) return;
    double ip = v->car.mass * v->car.wheelbase * v->car.wheelbase / 12;
    double ir = v->car.mass * v->car.track * v->car.track / 12;
    v->chassis.pitch_rate += dt * (pitch_m / ip - 6 * v->chassis.pitch_rate);
    v->chassis.roll_rate += dt * (roll_m / ir - 6 * v->chassis.roll_rate);
    v->chassis.pitch = zwc_clamp(v->chassis.pitch + dt * v->chassis.pitch_rate, -1, 1);
    v->chassis.roll = zwc_clamp(v->chassis.roll + dt * v->chassis.roll_rate, -1, 1);
    v->chassis.pitch_rate = zwc_clamp(v->chassis.pitch_rate, -20, 20);
    v->chassis.roll_rate = zwc_clamp(v->chassis.roll_rate, -20, 20);
}

static void clear_air(struct zwc_vehicle *v)
{
    v->airborne = true;
    v->chassis.pitch_rate = 0;
    v->chassis.roll_rate = 0;
    for (int i = 0; i < ZWC_WHEELS; ++i) {
        v->wheel[i].load = 0;
        v->chassis.load[i] = 0;
        v->wheel[i].grounded = false;
    }
}

static void coast(struct zwc_vehicle *v, double dt)
{
    double ch = cos(v->chassis.heading), sh = sin(v->chassis.heading);
    double u = v->chassis.vx, w = v->chassis.vy, sp = hypot(u, w);
    v->chassis.x += dt * (u * ch - w * sh);
    v->chassis.y += dt * (u * sh + w * ch);
    v->chassis.heading += dt * v->chassis.yaw_rate;
    v->chassis.vx -= dt * v->car.drag * sp * u / v->car.mass;
    v->chassis.vy -= dt * v->car.drag * sp * w / v->car.mass;
}

static void fall(struct zwc_vehicle *v, double dt)
{
    v->vz -= 9.81 * dt;
    v->z_height += dt * v->vz;
    v->vz = zwc_clamp(v->vz, -40, 40);
    clear_air(v);
}

static bool planar(struct zwc_vehicle *v, double dt)
{
    struct zchassis_input in = {0};
    struct zchassis_state out;
    double pitch = v->chassis.pitch, roll = v->chassis.roll;
    double pitch_rate = v->chassis.pitch_rate, roll_rate = v->chassis.roll_rate;
    if (!isfinite(v->throttle) || !isfinite(v->brake) || !isfinite(v->steer)) return false;
    in.throttle = zwc_clamp(v->throttle, 0, 1);
    in.brake = zwc_clamp(v->brake, 0, 1);
    in.steer = zwc_clamp(v->steer, -1, 1);
    in.surface = (enum zchassis_surface)majority(v);
    for (int i = 0; i < ZWC_WHEELS; ++i) {
        in.road.compression[i] = zwc_clamp(v->wheel[i].compression, -v->car.travel, v->car.travel);
        in.road.velocity[i] = zwc_clamp(v->wheel[i].compression_rate, -40, 40);
    }
    if (!zchassis_step(&v->car, &in, &v->chassis, dt, &out)) return false;
    v->chassis = out;
    v->chassis.pitch = pitch;
    v->chassis.roll = roll;
    v->chassis.pitch_rate = zwc_clamp(pitch_rate, -20, 20);
    v->chassis.roll_rate = zwc_clamp(roll_rate, -20, 20);
    v->chassis.vx += dt * (-9.81 * sin(pitch));
    v->chassis.vy += dt * (-9.81 * sin(roll));
    v->chassis.vx = zwc_clamp(v->chassis.vx, -80, 80);
    v->chassis.vy = zwc_clamp(v->chassis.vy, -40, 40);
    return true;
}

static bool heave(struct zwc_vehicle *v, double dt)
{
    int n = 0;
    double hsum = 0, rsum = 0, worst = -1e9, z_before, support, rise, z_rel, v_rel, dz;
    double ch = cos(v->chassis.heading), sh = sin(v->chassis.heading);
    double xdot = v->chassis.vx * ch - v->chassis.vy * sh;
    double zdot = v->chassis.vx * sh + v->chassis.vy * ch;
    for (int i = 0; i < ZWC_WHEELS; ++i) {
        const struct zwc_wheel *w = &v->wheel[i];
        if (!w->grounded) continue;
        hsum += w->height;
        if (w->ny > 0.25) rsum += (-w->nx / w->ny) * xdot + (-w->nz / w->ny) * zdot;
        n++;
    }
    if (!n) return true;
    support = hsum / n + v->car.cg_height;
    rise = rsum / n;
    z_before = v->z_height;
    z_rel = z_before - support;
    v_rel = v->vz - rise;
    v_rel += dt * ((-4 * v->car.spring) * z_rel - (4 * v->car.damping) * v_rel) / v->car.mass;
    z_rel += dt * v_rel;
    v->z_height = support + z_rel;
    v->vz = rise + v_rel;
    dz = v->z_height - z_before;
    for (int i = 0; i < ZWC_WHEELS; ++i) {
        v->wheel[i].compression -= dz;
        if (v->wheel[i].grounded && v->wheel[i].compression > worst) worst = v->wheel[i].compression;
    }
    if (worst > v->car.travel) {
        double lift = worst - v->car.travel;
        v->z_height += lift;
        for (int i = 0; i < ZWC_WHEELS; ++i) v->wheel[i].compression -= lift;
        if (v_rel < 0) v->vz = rise;
    }
    v->vz = zwc_clamp(v->vz, -40, 40);
    return isfinite(v->z_height) && isfinite(v->vz);
}

static bool finite_motion(const struct zwc_vehicle *v)
{
    return isfinite(v->z_height) && isfinite(v->vz) && isfinite(v->chassis.vx) &&
           isfinite(v->chassis.vy) && isfinite(v->chassis.yaw_rate) &&
           isfinite(v->chassis.x) && isfinite(v->chassis.y) && isfinite(v->chassis.heading);
}

static bool finite_pose(const struct zwc_vehicle *v)
{
    if (!finite_motion(v)) return false;
    return isfinite(v->chassis.pitch) && isfinite(v->chassis.roll) &&
           isfinite(v->chassis.pitch_rate) && isfinite(v->chassis.roll_rate) &&
           isfinite(v->chassis.ax) && isfinite(v->chassis.ay) &&
           isfinite(v->throttle) && isfinite(v->brake) && isfinite(v->steer);
}

static bool finite_wheel(const struct zwc_vehicle *v, int i)
{
    return isfinite(v->wheel[i].compression) && isfinite(v->wheel[i].compression_rate) &&
           isfinite(v->wheel[i].load) && isfinite(v->wheel[i].friction) &&
           isfinite(v->chassis.omega[i]) && isfinite(v->chassis.slip[i]);
}

static bool finite_vehicle(const struct zwc_vehicle *v)
{
    if (!finite_pose(v)) return false;
    for (int i = 0; i < ZWC_WHEELS; ++i)
        if (!finite_wheel(v, i)) return false;
    return true;
}

static void attitude(struct zwc_vehicle *v, int n, double dt)
{
    if (n == ZWC_WHEELS) align(v);
    else contact_moment(v, dt);
}

static bool substep(const struct zwc_terrain *t, struct zwc_vehicle *v, double dt)
{
    int n;
    if (!zwc_query_wheels(t, v, v->wheel)) return false;
    n = wheel_count(v);
    if (n == 0) {
        coast(v, dt);
        fall(v, dt);
        return finite_vehicle(v);
    }
    v->airborne = false;
    zwc_write_loads(v);
    attitude(v, n, dt);
    if (!planar(v, dt)) return false;
    if (!zwc_query_wheels(t, v, v->wheel)) return false;
    n = wheel_count(v);
    if (n == 0) {
        fall(v, dt);
        return finite_vehicle(v);
    }
    v->airborne = false;
    zwc_write_loads(v);
    if (n == ZWC_WHEELS) align(v);
    return heave(v, dt) && finite_vehicle(v);
}

bool zwc_step(const struct zwc_terrain *terrain, struct zwc_vehicle *vehicle, double dt)
{
    int n;
    double h;
    if (!terrain || !vehicle || !isfinite(dt) || dt < 1e-4 || dt > 0.05) return false;
    n = (int)ceil(dt / 0.002);
    if (n < 1) n = 1;
    if (n > 40) return false;
    h = dt / (double)n;
    for (int i = 0; i < n; ++i)
        if (!substep(terrain, vehicle, h)) return false;
    return true;
}
