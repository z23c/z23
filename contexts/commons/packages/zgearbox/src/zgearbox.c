/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zgearbox/zgearbox.h"
#include <math.h>
#include <stdint.h>

static bool range(double x, double low, double high)
{
    return isfinite(x) && x >= low && x <= high;
}

static double clamp(double x, double low, double high)
{
    return x < low ? low : x > high ? high : x;
}

static bool separate(const void *a, uintptr_t n, const void *b, uintptr_t m)
{
    if (!a || !b) return false;
    uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;
    return x <= y ? y - x >= n : x - y >= m;
}

#define DISTINCT(a, b) separate(a, sizeof *(a), b, sizeof *(b))

static bool valid_table(const zg_curve *c)
{
    if (c->count < 2 || c->count > 16) return false;
    double last = -1;
    for (int i = 0; i < c->count; ++i) {
        zg_knot k = c->table[i];
        if (!range(k.rpm, 0, 1e6) || k.rpm <= last ||
            !range(k.torque, 0, 1e7) || !range(k.slope, -1e6, 1e6)) return false;
        last = k.rpm;
    }
    return true;
}

static double interpolate(const zg_curve *c, double rpm)
{
    zg_knot a = c->table[0];
    if (rpm <= a.rpm) return a.torque;
    for (int i = 1; i < c->count; ++i) {
        zg_knot b = c->table[i];
        if (rpm < b.rpm) {
            double h = b.rpm - a.rpm;
            double t = (rpm - a.rpm) / h, u = 1 - t;
            double value = a.torque * u * u * (1 + 2*t) + b.torque * t * t * (1 + 2*u)
                         + h * t * u * (u * a.slope - t * b.slope);
            return clamp(value, 0, 1e7);
        }
        a = b;
    }
    return a.torque;
}

bool zg_torque(const zg_curve *c, double rpm, double throttle, double *out)
{
    if (!DISTINCT(c, out) || !valid_table(c) || !range(c->motor, ZG_ICE, ZG_ELECTRIC) ||
        !range(c->cutoff, 1, 1e6) || !range(c->idle, 0, c->cutoff) ||
        c->idle >= c->cutoff || !range(c->drag, 0, 1e7) ||
        !range(rpm, 0, 1e6) || !range(throttle, 0, 1)) return false;
    double floor = c->motor == ZG_ICE ? c->idle : 0;
    if (rpm < floor) throttle = clamp(1 - rpm / floor, throttle, 1);
    if (rpm >= c->cutoff) throttle = 0;
    *out = throttle * interpolate(c, rpm)
         - (1 - throttle) * c->drag * clamp((rpm - floor) / (c->cutoff - floor), 0, 1);
    return true;
}

static bool valid_box(const zg_box *b, int gear)
{
    if (b->gears < 1 || b->gears > 8 || gear < -1 || gear > b->gears ||
        !range(b->reverse, -100, -0.01) || !range(b->final_drive, 0.01, 100) ||
        !range(b->efficiency, 0, 1) || !range(b->down_rpm, 0, 1e6) ||
        !range(b->up_rpm, 0, 1e6) || b->down_rpm >= b->up_rpm) return false;
    for (int i = 0; i < b->gears; ++i)
        if (!range(b->forward[i], 0.01, 100)) return false;
    return true;
}

bool zg_transmit(const zg_box *b, int gear, double torque, double speed, zg_shaft *out)
{
    if (!DISTINCT(b, out) || !valid_box(b, gear) ||
        !range(torque, -1e8, 1e8) || !range(speed, -1e6, 1e6)) return false;
    double ratio = gear < 0 ? b->reverse : gear ? b->forward[gear - 1] : 0;
    double input = speed * ratio * b->final_drive;
    double axle = torque * ratio * b->final_drive;
    if (torque * input < 0) {
        if (b->efficiency < 1e-6) return false;
        axle /= b->efficiency;
    } else {
        axle *= b->efficiency;
    }
    *out = (zg_shaft){gear, axle, input};
    return true;
}

bool zg_shift(const zg_box *b, int gear, double rpm, int *next)
{
    if (!DISTINCT(b, next) || !valid_box(b, gear) || !range(rpm, 0, 1e6)) return false;
    int g = gear;
    if (gear > 0 && gear < b->gears && rpm > b->up_rpm &&
        rpm * b->forward[gear] > b->down_rpm * b->forward[gear-1]) ++g;
    if (gear > 1 && rpm < b->down_rpm &&
        rpm * b->forward[gear-2] < b->up_rpm * b->forward[gear-1]) --g;
    *next = g;
    return true;
}

bool zg_couple(const zg_link *l, zg_transfer *out)
{
    if (!DISTINCT(l, out) || !range(l->kind, ZG_CLUTCH, ZG_CONVERTER) ||
        !range(l->engine_speed, 0, 1e6) || !range(l->input_speed, -1e6, 1e6) ||
        !range(l->engagement, 0, 1) || !range(l->capacity, 0, 1e7) ||
        !range(l->stiffness, 0, 1e7) || !range(l->stall_ratio, 1, 10)) return false;
    double e = l->engagement;
    double slip = l->engine_speed - l->input_speed;
    double load = e * e * (3 - 2*e) * clamp(slip * l->stiffness, -l->capacity, l->capacity);
    double gain = 1;
    if (l->kind == ZG_CONVERTER && slip > 0 && l->engine_speed > 0) {
        double ratio = l->input_speed > 0 ? l->input_speed / l->engine_speed : 0;
        gain = l->stall_ratio / (1 + (l->stall_ratio - 1) * ratio);
    }
    *out = (zg_transfer){load, load * gain};
    return true;
}

bool zg_distribute(const zg_axle *a, zg_split *out)
{
    if (!DISTINCT(a, out) || !range(a->kind, ZG_OPEN, ZG_LOCKED) ||
        !range(a->torque, -1e12, 1e12) || !range(a->left_speed, -1e6, 1e6) ||
        !range(a->right_speed, -1e6, 1e6) || !range(a->bias_ratio, 1, 100) ||
        !range(a->viscosity, 0, 1e7)) return false;
    double l = a->left_speed, r = a->right_speed, mid = (l + r) * 0.5;
    double half = a->torque * 0.5;
    double limit = fabs(half) * (a->bias_ratio - 1) / (a->bias_ratio + 1);
    double bias = 0;
    if (a->kind == ZG_VISCOUS) bias = clamp((r - l) * a->viscosity, -limit, limit);
    if (a->kind == ZG_HELICAL || a->kind == ZG_LOCKED)
        bias = r > l ? limit : r < l ? -limit : 0;
    if (a->kind == ZG_LOCKED) l = r = mid;
    *out = (zg_split){half + bias, half - bias, mid, l, r};
    return true;
}

static bool valid_input(const zg_input *p)
{
    return range(p->dt, 1e-6, 0.1) && range(p->speed, -500, 500) &&
           range(p->radius, 0.01, 5) && range(p->track, 0.1, 10) &&
           range(p->throttle, 0, 1) && range(p->brake, 0, 1) &&
           range(p->brake_limit, 1, 1e7) && range(p->yaw, -100, 100) &&
           range(p->target_yaw, -100, 100) && range(p->yaw_gain, 0, 1e7);
}

static double pressure(double old, double demand, double slip, const zg_input *p)
{
    if (!p->abs_on || fabs(p->speed) < 1) return demand;
    if (slip < -0.15) return clamp(old - 12 * p->dt, 0, demand);
    if (slip > -0.09) return clamp(old + 2 * p->dt, 0, demand);
    return clamp(old, 0, demand);
}

bool zg_update(const zg_input *p, zg_control *state)
{
    if (!DISTINCT(p, state) || !valid_input(p)) return false;
    zg_control out = {0};
    double tcs_factor = 1;
    double dir = p->speed < 0 ? -1 : 1;
    double speed = fabs(p->speed);
    double lever = dir * p->track * p->brake_limit / (2 * p->radius);
    double correction = p->esp_on ? p->yaw_gain * (p->target_yaw - p->yaw) / lever : 0;
    bool over = (p->yaw - p->target_yaw) * p->yaw > 0;
    int corner = (over ? ZG_FL : ZG_RL) + (correction < 0);
    for (int i = 0; i < 4; ++i) {
        if (!range(p->wheel_speed[i], -1e6, 1e6) || !range(state->pressure[i], 0, 1))
            return false;
        double slip = (dir * p->wheel_speed[i] * p->radius - speed) / (speed < 1 ? 1 : speed);
        out.slip[i] = slip;
        if (p->tcs_on && slip > 0.1)
            tcs_factor = fmin(tcs_factor, clamp(1 - (slip - 0.1) * 5, 0, 1));
        double demand = p->brake + (i == corner ? fabs(correction) : 0);
        out.pressure[i] = pressure(state->pressure[i], clamp(demand, 0, 1), slip, p);
        out.yaw_moment += (i % 2 ? -lever : lever) * out.pressure[i];
    }
    out.throttle = p->throttle * tcs_factor;
    *state = out;
    return true;
}
