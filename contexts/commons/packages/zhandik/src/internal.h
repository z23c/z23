/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZHANDIK_INTERNAL_H
#define ZHANDIK_INTERNAL_H

#include "zhandik/zhandik.h"
#include <math.h>

#define HAND_PI 3.14159265358979323846
#define CONTACT_EPS_M 0.000005

typedef zdq_vec vec;

struct hand_path {
    const struct zhandik_finger *finger;
    double flex[ZHANDIK_JOINTS], open_yaw, yaw_delta, mirror;
    double speed;
};

struct hand_chain {
    vec point[ZHANDIK_JOINTS + 1];
    zanim_quat local[ZHANDIK_JOINTS];
};

struct hand_surface {
    struct zhandik_target target;
    zdq_matrix to_target;
};

static inline vec add(vec a, vec b)
{
    return (vec){a.x + b.x, a.y + b.y, a.z + b.z};
}

static inline vec sub(vec a, vec b)
{
    return (vec){a.x - b.x, a.y - b.y, a.z - b.z};
}

static inline vec scale(vec a, double s)
{
    return (vec){a.x * s, a.y * s, a.z * s};
}

static inline double dot(vec a, vec b)
{
    return a.x*b.x + a.y*b.y + a.z*b.z;
}

static inline vec cross(vec a, vec b)
{
    return (vec){a.y*b.z - a.z*b.y, a.z*b.x - a.x*b.z, a.x*b.y - a.y*b.x};
}

static inline double length(vec a) { return hypot(hypot(a.x, a.y), a.z); }

static inline double clamp(double x, double lo, double hi)
{
    return fmin(hi, fmax(lo, x));
}

static inline bool finite_vec(vec a)
{
    return isfinite(a.x) && isfinite(a.y) && isfinite(a.z);
}

static inline vec direction(const zdq_matrix *m, vec v)
{
    return (vec){dot((vec){m->m[0][0], m->m[0][1], m->m[0][2]}, v),
                 dot((vec){m->m[1][0], m->m[1][1], m->m[1][2]}, v),
                 dot((vec){m->m[2][0], m->m[2][1], m->m[2][2]}, v)};
}

bool hand_unit(vec a, vec *out);
bool hand_place(const struct zhandik_request *r, struct zhandik_result *out,
                vec *palm_shift, zdq_matrix *world_to_palm);
bool hand_surface_init(const struct zhandik_target *target, struct hand_surface *s);
double hand_clearance(const struct hand_surface *s, vec goal_point);
double hand_surface_gap(const struct hand_surface *s, const struct hand_path *path,
                        const struct hand_chain *chain, vec shift);
double hand_self_gap(const struct hand_path paths[ZHANDIK_DIGITS],
                     const struct hand_chain chains[ZHANDIK_DIGITS]);
void hand_paths(const struct zhandik_request *r, struct hand_path paths[ZHANDIK_DIGITS]);
void hand_fk(const struct hand_path *p, double t, struct hand_chain *out);
bool hand_sweep(const struct hand_surface *s, const struct hand_path paths[ZHANDIK_DIGITS],
                vec shift, double weight, double stop[ZHANDIK_DIGITS]);

#endif
