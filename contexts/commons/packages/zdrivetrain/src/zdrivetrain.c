/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zdrivetrain/zdrivetrain.h"
#include <math.h>
#include <string.h>

static const double rad = 0.10471975511965977;

static double lesser(double a, double b)
{
    return a < b ? a : b;
}

static double clip(double x, double limit)
{
    return x < -limit ? -limit : lesser(x, limit);
}

static bool range(double x, double lo, double hi)
{
    return x >= lo && x <= hi;
}

struct zd_config zd_default(void)
{
    return (struct zd_config){
        .idle = 850, .peak = 3500, .redline = 6500, .torque = 310,
        .drag = 65, .capacity = 450, .engine_i = .25, .shaft_i = .4,
        .wheel_i = 1.2, .efficiency = .94, .bias = 3, .optimal_slip = .15,
        .reverse = -12, .forward = {13, 8, 5.5, 4, 3.2}, .count = 5,
        .mode = ZD_OPEN
    };
}

static bool drivetrain(const struct zd_config *c)
{
    if (!range(c->reverse, -1000, -.001) || !c->count || c->count > ZD_GEARS)
        return false;
    for (size_t i = 0; i < c->count; ++i)
        if (!range(c->forward[i], .001, 1000)) return false;
    return range(c->engine_i, .0001, 1e6) && range(c->shaft_i, .0001, 1e6)
        && range(c->wheel_i, .0001, 1e6) && range(c->efficiency, .001, 1)
        && c->efficiency < 1 && range(c->optimal_slip, .001, .99)
        && range(c->bias, 1, 1000) && c->mode >= ZD_OPEN && c->mode <= ZD_LSD;
}

static bool engine_valid(const struct zd_config *c)
{
    return 1 <= c->idle && c->idle < c->peak && c->peak < c->redline
        && c->redline <= 1e6 && range(c->torque, .001, 1e8)
        && range(c->drag, 0, 1e8) && range(c->capacity, .001, 1e8);
}

static bool controls(const struct zd_input *u, int count)
{
    return u->gear >= -1 && u->gear <= count && range(u->dt, 1e-9, 1)
        && range(u->throttle, 0, 1) && range(u->engagement, 0, 1)
        && range(u->brake, 0, 1e9) && range(u->rolling_speed, -1e6, 1e6)
        && range(u->grip_l, 0, 1e9) && range(u->grip_r, 0, 1e9)
        && range(u->road_l, -1e9, 1e9) && range(u->road_r, -1e9, 1e9);
}

static bool overlap(const void *a, size_t n, const void *b, size_t m)
{
    uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;
    return x <= y ? y - x < n : x - y < m;
}

#define OVERLAP(a,b) overlap(a, sizeof *(a), b, sizeof *(b))

static bool separate(const struct zd_config *c, const struct zd_input *u,
                     struct zd_state *s, struct zd_result *r)
{
    return c && u && s && r && !OVERLAP(c,u) && !OVERLAP(c,s)
        && !OVERLAP(c,r) && !OVERLAP(u,s) && !OVERLAP(u,r) && !OVERLAP(s,r);
}

static double available(enum zd_mode mode, double bias, double l, double r)
{
    double low = lesser(l, r);
    if (mode == ZD_LOCKED) return l + r;
    return low + lesser(l > r ? l : r, low * (mode == ZD_OPEN ? 1 : bias));
}

bool zd_distribute(enum zd_mode mode, double bias, double requested,
                   double l, double r, struct zd_split *out)
{
    if (!out || mode < ZD_OPEN || mode > ZD_LSD || !range(bias, 1, 1000)
        || !range(requested, -1e15, 1e15) || !range(l, 0, 1e9)
        || !range(r, 0, 1e9)) return false;
    double total = clip(requested, available(mode, bias, l, r));
    double low = clip(total / 2, lesser(l, r));
    double high = total - low;
    if (mode == ZD_LOCKED) high = clip(high, l > r ? l : r);
    out->left = l <= r ? low : high;
    out->right = l <= r ? high : low;
    return true;
}

static double map(const struct zd_config *c, double rpm, double throttle)
{
    double idle = lesser(1, rpm / c->idle);
    double drag = c->drag * rpm / c->redline;
    if (rpm >= c->redline) return -drag;
    double scale = .6 * idle;
    if (rpm >= c->idle)
        scale = .6 + .4 * (rpm - c->idle) / (c->peak - c->idle);
    if (rpm >= c->peak)
        scale = 1 - .3 * (rpm - c->peak) / (c->redline - c->peak);
    double governor = c->torque * (1 - idle);
    return c->torque * throttle * scale + governor - (1 - throttle) * drag;
}

static double energy(const struct zd_state *s, double ie, double iw)
{
    double w = s->rpm * rad;
    return .5 * (ie * w * w + iw * (s->left * s->left + s->right * s->right));
}

static double brake(const struct zd_input *u, double optimal, double iw,
                    double *wheel, struct zd_result *r)
{
    double speed = fabs(*wheel), rolling = fabs(u->rolling_speed);
    double target = rolling > 1 && *wheel * u->rolling_speed > 0 ? rolling * (1 - optimal) : 0;
    double margin = speed > target ? speed - target : 0;
    double delta = lesser(u->brake * u->dt / iw, margin);
    r->loss += iw * delta * (speed - .5 * delta);
    if (*wheel < 0) delta = -delta;
    *wheel -= delta;
    return delta * iw / u->dt;
}

static double external(const struct zd_config *c, const struct zd_input *u,
                       struct zd_state *s, struct zd_result *r, double iw)
{
    double w = s->rpm * rad;
    r->engine = map(c, s->rpm, u->throttle);
    double next = lesser(w + r->engine * u->dt / c->engine_i, c->redline * rad);
    if (next < 0) next = 0;
    r->work = .5 * c->engine_i * (next - w) * (next + w);
    double l = u->road_l, right = u->road_r;
    if (c->mode == ZD_LOCKED) l = right = .5 * (l + right);
    double dl = l * u->dt / iw, dr = right * u->dt / iw;
    r->work += u->dt * (l * (s->left + .5 * dl) + right * (s->right + .5 * dr));
    s->left += dl;
    s->right += dr;
    r->brakes.left = brake(u, c->optimal_slip, iw, &s->left, r);
    r->brakes.right = brake(u, c->optimal_slip, iw, &s->right, r);
    return next;
}

static void lock_axle(struct zd_state *s, double iw, struct zd_result *r)
{
    double diff = s->left - s->right;
    r->loss += .25 * iw * diff * diff;
    s->left = s->right = .5 * (s->left + s->right);
}

/* Bias may slow relative motion but cannot drive it through zero. */
static double traction(const struct zd_config *c, const struct zd_input *u,
                       double diff, double iw, double direction)
{
    double l = u->grip_l, r = u->grip_r;
    double limit = available(c->mode, c->bias, l, r);
    if (c->mode != ZD_LSD) return limit;
    double closing = (l < r ? diff : -diff) * direction;
    if (closing < 0) closing = 0;
    return lesser(limit, 2 * lesser(l, r) + closing * iw / u->dt);
}

static void apply_drive(enum zd_mode mode, struct zd_state *s, struct zd_result *r,
                        double dt, double iw)
{
    double left = r->drive.left * dt, right = r->drive.right * dt;
    s->left += left / iw;
    s->right += right / iw;
    if (mode == ZD_LOCKED) {
        /* The rigid spool cancels relative impulse without dissipating work. */
        r->spool = .5 * (right - left) / dt;
        s->left = s->right = .5 * (s->left + s->right);
    }
}

static double couple(const struct zd_config *c, const struct zd_input *u,
                     struct zd_state *s, struct zd_result *r, double w, double iw)
{
    double g = r->ratio, mean = .5 * (s->left + s->right);
    double slip = w - g * mean;
    double k = g * (slip >= 0 ? c->efficiency : 1 / c->efficiency);
    double diff = s->left - s->right;
    double grip = traction(c, u, diff, iw, k * slip >= 0 ? 1 : -1);
    double cap = lesser(c->capacity * u->engagement, grip / fabs(k));
    double impulse = clip(slip / (1 / c->engine_i + g * k / (2 * iw)), cap * u->dt);
    if (impulse > w * c->engine_i) impulse = w * c->engine_i;
    double floor = (w - c->redline * rad) * c->engine_i;
    if (impulse < floor) impulse = floor;
    r->clutch = impulse / u->dt;
    zd_distribute(c->mode, c->bias, k * r->clutch, u->grip_l, u->grip_r, &r->drive);
    apply_drive(c->mode, s, r, u->dt, iw);
    double next = w - impulse / c->engine_i;
    double mid = .5 * mean + .25 * (s->left + s->right);
    r->loss += impulse * (.5 * (w + next) - k * mid);
    r->loss -= .25 * u->dt * (r->drive.left - r->drive.right)
               * (diff + (s->left - s->right));
    return next;
}

static bool valid_state(const struct zd_state *s, double redline)
{
    return range(s->rpm, 0, redline) && range(s->left, -1e6, 1e6)
        && range(s->right, -1e6, 1e6);
}

bool zd_step(const struct zd_config *c, const struct zd_input *u,
             struct zd_state *state, struct zd_result *result)
{
    if (!separate(c, u, state, result) || !drivetrain(c) || !engine_valid(c)
        || !controls(u, (int)c->count) || !valid_state(state, c->redline)) return false;
    struct zd_state s = *state;
    struct zd_result r = {0};
    if (u->gear > 0) r.ratio = c->forward[u->gear - 1];
    if (u->gear < 0) r.ratio = c->reverse;
    r.reflected = c->engine_i * r.ratio * r.ratio + c->shaft_i;
    double iw = c->wheel_i + .5 * c->shaft_i;
    if (c->mode == ZD_LOCKED) lock_axle(&s, iw, &r);
    double w = external(c, u, &s, &r, iw);
    if (r.ratio != 0) w = couple(c, u, &s, &r, w, iw);
    s.rpm = lesser(c->redline, fabs(w) / rad);
    if (!valid_state(&s, c->redline)) return false;
    r.energy_change = energy(&s, c->engine_i, iw) - energy(state, c->engine_i, iw);
    *state = s;
    *result = r;
    return true;
}

bool zd_balanced(const struct zd_result *r, double tolerance_j)
{
    return r && isfinite(tolerance_j) && tolerance_j >= 0
        && r->loss >= -tolerance_j
        && fabs(r->work - r->loss - r->energy_change) <= tolerance_j;
}

uint64_t zd_digest(const struct zd_state *s)
{
    if (!s || !valid_state(s, 1e6)) return 0;
    double values[] = {s->rpm, s->left, s->right};
    static_assert(sizeof(double) == sizeof(uint64_t));
    uint64_t hash = UINT64_C(14695981039346656037);
    for (size_t i = 0; i < 3; ++i) {
        uint64_t bits = 0;
        if (values[i] != 0) memcpy(&bits, &values[i], sizeof bits);
        for (unsigned j = 0; j < 8; ++j) {
            hash = (hash ^ (uint8_t)bits) * UINT64_C(1099511628211);
            bits >>= 8;
        }
    }
    return hash;
}
