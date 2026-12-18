/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZAIRGROUND_INTERNAL_H
#define ZAIRGROUND_INTERNAL_H

#include "zairground/zairground.h"
#include <math.h>

#define ZAG_PI 3.14159265358979323846
#define ZAG_G 9.80665

typedef struct zair_vec3 zag_vec;
typedef struct zair_quat zag_quat;

struct zag_load {
    zag_vec force;  /* world */
    zag_vec moment; /* body */
};

static inline bool zag_range(double v, double min, double max)
{
    return v >= min && v <= max;
}

static inline double zag_clamp(double x, double min, double max)
{
    return fmin(max, fmax(min, x));
}

static inline zag_vec zag_add(zag_vec a, zag_vec b)
{
    return (zag_vec){a.x + b.x, a.y + b.y, a.z + b.z};
}

static inline zag_vec zag_scale(zag_vec a, double k)
{
    return (zag_vec){a.x * k, a.y * k, a.z * k};
}

static inline double zag_dot(zag_vec a, zag_vec b)
{
    return a.x * b.x + a.y * b.y + a.z * b.z;
}

static inline zag_vec zag_cross(zag_vec a, zag_vec b)
{
    return (zag_vec){a.y*b.z - a.z*b.y, a.z*b.x - a.x*b.z, a.x*b.y - a.y*b.x};
}

static inline zag_vec zag_rotate(zag_quat q, zag_vec v)
{
    zag_vec u = {q.x, q.y, q.z};
    zag_vec t = zag_scale(zag_cross(u, v), 2);
    return zag_add(v, zag_add(zag_scale(t, q.w), zag_cross(u, t)));
}

static inline zag_vec zag_body(zag_quat q, zag_vec v)
{
    return zag_rotate((zag_quat){q.w, -q.x, -q.y, -q.z}, v);
}

static inline bool zag_vector(zag_vec v, double max)
{
    return fabs(v.x) <= max && fabs(v.y) <= max && fabs(v.z) <= max;
}

static inline double zag_mass(const struct zairground_config *c,
                              const struct zairground_state *s)
{
    return c->aircraft.dry_mass_kg + s->aircraft.fuel_kg;
}

bool zag_config(const struct zairground_config *c);
bool zag_runway(const struct zairground_runway *r);
bool zag_controls(const struct zairground_controls *u);
bool zag_state(const struct zairground_state *s);
bool zag_separate(const void *a, size_t n, const void *b, size_t m);
bool zag_aero(const struct zairground_config *c, const struct zairground_controls *u,
              const struct zairground_runway *r, zp_station *scratch, size_t capacity,
              struct zairground_state *s, struct zag_load *load);
bool zag_contacts(const struct zairground_config *c, const struct zairground_controls *u,
                  const struct zairground_runway *r, struct zairground_state *s,
                  struct zag_load *load);
double zag_spring(const struct zairground_strut *g, double stroke);
#endif
