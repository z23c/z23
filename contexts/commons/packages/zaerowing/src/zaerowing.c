/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zaerowing/zaerowing.h"

#include <math.h>

static const double pi = 3.14159265358979323846;

static bool separate(const void *a, size_t n, const void *b, size_t m)
{
    uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;
    if (n > UINTPTR_MAX - x || m > UINTPTR_MAX - y) return false;
    return x < y ? y - x >= n : x - y >= m;
}

static bool within(double x, double low, double high)
{
    return x >= low && x <= high;
}

static bool valid_foil(const zaerowing_foil *f)
{
    return within(f->aspect, 0.01, 1000) && within(f->efficiency, 0.01, 1) &&
           within(f->cd0, 0, 2) && within(f->cm0, -2, 2) &&
           within(f->stall, 0.01, 1) && within(f->transition, 0.001, 0.5);
}

static double ground(double ratio)
{
    if (ratio >= 1) {
        double t = 0.0625 / ratio;
        return 1 / (1 + t * t);
    }
    double t = 16 * ratio;
    return t * t / (1 + t * t);
}

static zaerowing_polar polar(const zaerowing_foil *f, double angle, double mach,
                             double ratio)
{
    double a = remainder(angle, 2 * pi);
    double t = fmin(1, fmax(0, (fabs(a) - f->stall) / f->transition));
    double w = t * t * (3 - 2 * t);
    double m = fmin(mach, 0.85);
    double slope = 2 * pi * f->aspect / (f->aspect + 2);
    double attached = slope * a / sqrt(1 - m * m);
    double s = fabs(a) == pi ? 0 : sin(a);
    double plate = 2 * s * cos(a);
    double cl = (1 - w) * attached + w * plate;
    double di = ground(ratio) * cl * cl / (pi * f->efficiency * f->aspect);
    double cd = f->cd0 + di + w * 2 * s * s;
    /* Separated normal force acts at midchord, a quarter chord aft. */
    double cm = (1 - w) * f->cm0 - 0.5 * w * s;
    return (zaerowing_polar){cl, cd, cm, di};
}

bool zaerowing_section(const zaerowing_foil *foil, double alpha, double delta_alpha0,
                       double mach, double height_over_span, zaerowing_polar *out)
{
    if (!foil || !out || !separate(foil, sizeof *foil, out, sizeof *out)) return false;
    if (!valid_foil(foil) || !within(alpha, -pi, pi) ||
        !within(delta_alpha0, -pi, pi) || !isfinite(mach) || mach < 0 ||
        !isfinite(height_over_span) || height_over_span < 0) return false;
    *out = polar(foil, alpha - delta_alpha0, mach, height_over_span);
    return true;
}

static bool valid_vec(zaerowing_vec v)
{
    return fabs(v.x) <= 1e6 && fabs(v.y) <= 1e6 && fabs(v.z) <= 1e6;
}

static bool valid_state(const zaerowing_state *s)
{
    return valid_vec(s->velocity) && valid_vec(s->omega) &&
           within(s->altitude, -1000, 20000) && within(s->height, 0, 1e7) &&
           fabs(s->flap) <= pi && fabs(s->aileron) <= pi && fabs(s->elevator) <= pi;
}

static bool valid_strip(const zaerowing_strip *b)
{
    return valid_vec(b->arm) && valid_foil(&b->foil) &&
           within(b->area, 1e-9, 1e6) && within(b->chord, 1e-9, 1e6) &&
           within(b->span, 1e-9, 1e6) && fabs(b->incidence) <= pi &&
           fabs(b->bank) <= pi && fabs(b->flap_gain) <= 1 &&
           fabs(b->aileron_gain) <= 1 && fabs(b->elevator_gain) <= 1;
}

static zaerowing_vec cross(zaerowing_vec a, zaerowing_vec b)
{
    return (zaerowing_vec){a.y*b.z - a.z*b.y, a.z*b.x - a.x*b.z, a.x*b.y - a.y*b.x};
}

static zaerowing_vec add(zaerowing_vec a, zaerowing_vec b)
{
    return (zaerowing_vec){a.x + b.x, a.y + b.y, a.z + b.z};
}

typedef struct { double density, sound; } atmosphere;

static atmosphere isa(double h)
{
    double gas = 287.05287, g = 9.80665, lapse = 0.0065;
    double temp = 288.15 - lapse * fmin(h, 11000);
    double pressure = 101325 * pow(temp / 288.15, g / (gas * lapse));
    if (h > 11000) pressure *= exp(-g * (h - 11000) / (gas * temp));
    return (atmosphere){pressure / (gas * temp), sqrt(1.4 * gas * temp)};
}

static void accumulate(const zaerowing_state *s, const zaerowing_strip *b,
                       atmosphere air, zaerowing_loads *total)
{
    zaerowing_vec v = add(s->velocity, cross(s->omega, b->arm));
    double c = cos(b->bank), d = sin(b->bank);
    double normal = c * v.z - d * v.y;
    double speed = hypot(v.x, normal);
    if (speed == 0) return;

    double shift = -(b->flap_gain * s->flap + b->aileron_gain * s->aileron +
                     b->elevator_gain * s->elevator);
    double angle = atan2(normal, v.x) + b->incidence - shift;
    zaerowing_polar p = polar(&b->foil, angle, speed / air.sound, s->height / b->span);
    double scale = 0.5 * air.density * speed * b->area;
    double axial = scale * (p.cl * normal - p.cd * v.x);
    double down = -scale * (p.cl * v.x + p.cd * normal);
    zaerowing_vec force = {axial, -d * down, c * down};
    double pitch = scale * speed * b->chord * p.cm;
    zaerowing_vec couple = {0, c * pitch, d * pitch};
    total->force = add(total->force, force);
    total->moment = add(total->moment, add(cross(b->arm, force), couple));
}

static uint64_t digest(zaerowing_vec f, zaerowing_vec m)
{
    double values[] = {f.x, f.y, f.z, m.x, m.y, m.z};
    uint64_t hash = UINT64_C(14695981039346656037);
    for (size_t i = 0; i < 6; ++i) {
        int exponent = 0;
        double fraction = frexp(fabs(values[i]), &exponent);
        uint64_t bits = (uint64_t)ldexp(fraction, 53);
        if (values[i] < 0) bits |= UINT64_C(1) << 53;
        for (unsigned j = 0; j < 8; ++j) {
            hash = (hash ^ (uint8_t)(bits >> (8 * j))) * UINT64_C(1099511628211);
        }
        for (unsigned j = 0; j < 4; ++j) {
            uint32_t e = (uint32_t)exponent;
            hash = (hash ^ (uint8_t)(e >> (8 * j))) * UINT64_C(1099511628211);
        }
    }
    return hash;
}

bool zaerowing_integrate(const zaerowing_state *state, const zaerowing_strip *strips,
                         size_t count, size_t capacity, zaerowing_loads *out)
{
    if (!state || !strips || !out || !count || count > capacity ||
        capacity > ZAEROWING_MAX_STRIPS) return false;
    size_t bytes = capacity * sizeof *strips;
    if (!separate(state, sizeof *state, out, sizeof *out) ||
        !separate(strips, bytes, out, sizeof *out) ||
        !separate(state, sizeof *state, strips, bytes) || !valid_state(state)) return false;

    atmosphere air = isa(state->altitude);
    zaerowing_loads total = {};
    for (size_t i = 0; i < count; ++i) {
        if (!valid_strip(&strips[i])) return false;
        accumulate(state, &strips[i], air, &total);
    }
    total.digest = digest(total.force, total.moment);
    *out = total;
    return true;
}
