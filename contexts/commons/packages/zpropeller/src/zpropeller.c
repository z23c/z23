/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zpropeller/zpropeller.h"
#include <math.h>
#include <string.h>

static const double pi = 3.14159265358979323846;

static bool apart(const void *a, size_t n, const void *b, size_t m)
{
    uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;
    if (x > UINTPTR_MAX - n || y > UINTPTR_MAX - m) return false;
    return x < y ? y - x >= n : x - y >= m;
}

static bool buffers(const zp_rotor *r, const zp_flight *f,
                    zp_station *s, size_t cap, zp_result *out)
{
    if (!r || !f || !s || !out || cap > SIZE_MAX / sizeof *s) return false;
    size_t n = cap * sizeof *s;
    return apart(r, sizeof *r, f, sizeof *f)
        && apart(s, n, r, sizeof *r) && apart(s, n, f, sizeof *f)
        && apart(out, sizeof *out, s, n) && apart(out, sizeof *out, r, sizeof *r)
        && apart(out, sizeof *out, f, sizeof *f);
}

static bool geometry(const zp_rotor *r, size_t cap)
{
    if (r->count < 3 || r->count > 65536 || cap < r->count) return false;
    return r->hub >= 1e-5 && r->hub < r->radius && r->radius <= 100
        && r->chord > 0 && r->chord <= r->radius
        && r->pitch_length >= 0 && r->pitch_length <= 1000
        && r->inertia >= 0 && r->inertia <= 1e9
        && r->blades >= 1 && r->blades <= 64;
}

static bool operating(const zp_flight *f)
{
    return fabs(f->sideslip) < pi / 2 && f->density >= 1e-8 && f->density <= 100
        && f->speed >= 0 && f->speed <= 2000
        && fabs(f->alpha) < pi / 2 && fabs(f->collective) <= pi / 2
        && f->rpm >= 0 && f->rpm <= 1e6 && (f->rpm == 0 || f->rpm >= 1e-6)
        && fabs(f->pitch_rate) <= 1e4 && fabs(f->yaw_rate) <= 1e4;
}

typedef struct {
    double speed, u, beta, solidity, gap, scale, cross;
} section;

typedef struct {
    double normal, tangent, loss, denominator;
} forces;

static forces polar(double beta, double phi)
{
    double cl = 1.5 * tanh((2 * pi / 1.5) * (beta - phi));
    double cd = 0.012 + 0.018 * cl * cl;
    return (forces){.normal = cl * cos(phi) - cd * sin(phi),
                    .tangent = cl * sin(phi) + cd * cos(phi)};
}

/* Eliminate relative speed W using both annular momentum balances.
   The residual is multiplied by 4 F sin(phi) to avoid division near the tip. */
static double balance(section b, double phi, forces *p)
{
    *p = polar(b.beta, phi);
    double sn = sin(phi);
    p->loss = 2 / pi * acos(exp(-b.gap / sn));
    double k = 4 * p->loss * sn;
    p->denominator = k * cos(phi) + b.solidity * p->tangent;
    return b.u * (k * sn - b.solidity * p->normal) - b.speed * p->denominator;
}

static bool inflow(section b, zp_station *s)
{
    double lo = 0, hi = pi / 2;
    forces p;
    if (b.beta <= 0 || balance(b, hi, &p) <= 0) return false;
    for (unsigned i = 0; i < 64; ++i) {
        double mid = (lo + hi) / 2;
        if (balance(b, mid, &p) > 0) hi = mid;
        else lo = mid;
    }
    double phi = (lo + hi) / 2;
    double residual = balance(b, phi, &p);
    if (p.denominator <= 0 || fabs(residual) > 1e-12 * (b.u + b.speed))
        return false;
    double w = b.u * 4 * p.loss * sin(phi) / p.denominator;
    s->loss = p.loss;
    s->induced = w * sin(phi) - b.speed;
    s->axial_factor = b.speed > 0 ? s->induced / b.speed : 0;
    s->swirl_factor = b.solidity * p.tangent / p.denominator;
    s->thrust_per_m = b.scale * w * w * p.normal;
    s->torque_per_m = b.scale * w * w * p.tangent * s->radius;
    return isfinite(s->axial_factor) && isfinite(s->thrust_per_m)
        && isfinite(s->torque_per_m);
}

static double asymmetric(section b, const zp_station *s)
{
    if (b.cross == 0) return 0;
    double axial = b.speed + s->induced;
    double mean = b.u * (1 - s->swirl_factor);
    double sum = 0;
    for (int i = 0; i < 32; ++i) {
        double side = cos(2 * pi * i / 32);
        double u = mean + b.cross * side;
        double cn = polar(b.beta, atan2(axial, u)).normal;
        sum -= side * cn * (axial * axial + u * u);
    }
    return b.scale * s->radius * sum / 32;
}

static bool integrate(const zp_rotor *r, const zp_flight *f, double omega,
                      zp_station *s, zp_result *out)
{
    double step = (r->radius - r->hub) / (r->count - 1);
    double width = r->blades * r->chord;
    double forward = f->speed * cos(f->sideslip);
    double down = forward * sin(f->alpha), right = f->speed * sin(f->sideslip);
    double cross = hypot(down, right);
    for (size_t i = 0; i < r->count; ++i) {
        bool tip = i == r->count - 1;
        double x = tip ? r->radius : r->hub + i * step;
        s[i] = (zp_station){.radius = x};
        if (tip || omega == 0) continue;
        section b = {
            .speed = forward * cos(f->alpha), .cross = cross,
            .u = omega * x, .beta = f->collective + atan2(r->pitch_length, 2*pi*x),
            .solidity = width / (2*pi*x), .gap = r->blades * (r->radius-x) / (2*x),
            .scale = 0.5 * f->density * width
        };
        if (!inflow(b, &s[i])) return false;
        double weight = i == 0 ? step / 2 : step;
        out->thrust += weight * s[i].thrust_per_m;
        out->torque += weight * s[i].torque_per_m;
        if (cross > 0) {
            double moment = weight * asymmetric(b, &s[i]);
            out->yaw += moment * (down / cross);
            out->pitch += moment * (right / cross);
        }
    }
    return true;
}

static bool evaluate(const zp_rotor *r, const zp_flight *f, zp_station *s,
                     zp_result *out)
{
    double n = f->rpm / 60, omega = 2 * pi * n, d = 2 * r->radius;
    zp_result a = {.collective = f->collective};
    if (!integrate(r, f, omega, s, &a)) return false;
    if (n > 0) {
        double scale = f->density * n * n * d * d * d * d;
        a.power = omega * a.torque;
        a.advance = f->speed * cos(f->sideslip) * cos(f->alpha) / (n * d);
        a.ct = a.thrust / scale;
        a.cp = a.power / (scale * n * d);
        if (a.ct > 0 && a.cp > 0) a.efficiency = a.advance * a.ct / a.cp;
        a.gyro_pitch = -r->inertia * omega * f->yaw_rate;
        a.gyro_yaw = r->inertia * omega * f->pitch_rate;
        if (!isfinite(a.ct) || !isfinite(a.cp) || !isfinite(a.yaw) || !isfinite(a.pitch)
            || !(a.efficiency <= 1) || (a.ct > 0 && a.cp <= 0)) return false;
    }
    *out = a;
    return true;
}

static bool valid_inputs(const zp_rotor *r, const zp_flight *f, zp_station *s,
                         size_t cap, zp_result *out)
{
    return buffers(r, f, s, cap, out) && geometry(r, cap) && operating(f);
}

bool zp_solve(const zp_rotor *r, const zp_flight *f, zp_station *s,
              size_t cap, zp_result *out)
{
    return valid_inputs(r, f, s, cap, out) && evaluate(r, f, s, out);
}

bool zp_govern(const zp_rotor *r, const zp_flight *target, double torque,
               double low, double high, zp_station *s, size_t cap, zp_result *out)
{
    if (!valid_inputs(r, target, s, cap, out)
        || target->rpm == 0 || !(torque > 0) || !(low < high)
        || low < -pi/2 || high > pi/2) return false;
    zp_flight f = *target;
    zp_result a;
    f.collective = low;
    if (!evaluate(r, &f, s, &a) || a.torque > torque) return false;
    f.collective = high;
    if (!evaluate(r, &f, s, &a) || a.torque < torque) return false;
    for (int i = 0; i < 56; ++i) {
        f.collective = (low + high) / 2;
        if (!evaluate(r, &f, s, &a)) return false;
        if (a.torque < torque) low = f.collective;
        else high = f.collective;
    }
    if (fabs(a.torque - torque) > 1e-10 * torque) return false;
    *out = a;
    return true;
}

uint64_t zp_digest(const zp_result *a)
{
    if (!a) return 0;
    const double values[] = {a->thrust, a->torque, a->power, a->advance, a->ct,
        a->cp, a->efficiency, a->pitch, a->yaw, a->gyro_pitch, a->gyro_yaw, a->collective};
    uint64_t h = UINT64_C(14695981039346656037);
    for (size_t i = 0; i < sizeof values / sizeof *values; ++i) {
        uint64_t bits;
        static_assert(sizeof bits == sizeof(double));
        if (!isfinite(values[i])) return 0;
        memcpy(&bits, &values[i], sizeof bits);
        for (unsigned j = 0; j < 8; ++j) {
            h = (h ^ (uint8_t)bits) * UINT64_C(1099511628211);
            bits >>= 8;
        }
    }
    return h;
}
