/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZRAGBLEND_INTERNAL_H
#define ZRAGBLEND_INTERNAL_H

#include "zragblend/zragblend.h"
#include <math.h>

typedef struct zrg_vec3 vec;
typedef zdq_quat quat;

static inline vec add(vec a, vec b)
{
    return (vec){a.x + b.x, a.y + b.y, a.z + b.z};
}

static inline vec scale(vec a, double k)
{
    return (vec){a.x * k, a.y * k, a.z * k};
}

static inline vec sub(vec a, vec b)
{
    return add(a, scale(b, -1));
}

static inline double dot(vec a, vec b)
{
    return a.x * b.x + a.y * b.y + a.z * b.z;
}

static inline vec cross(vec a, vec b)
{
    return (vec){a.y * b.z - a.z * b.y, a.z * b.x - a.x * b.z,
                 a.x * b.y - a.y * b.x};
}

static inline double length(vec v)
{
    return sqrt(dot(v, v));
}

static inline vec unit(vec v)
{
    double n = length(v);
    return n > 1e-9 ? scale(v, 1 / n) : (vec){0};
}

static inline vec limit(vec v, double maximum)
{
    double n = length(v);
    return n > maximum ? scale(v, maximum / n) : v;
}

static inline vec from_anim(zanim_vec3 v)
{
    return (vec){v.x, v.y, v.z};
}

static inline zanim_vec3 to_anim(vec v)
{
    return (zanim_vec3){(float)v.x, (float)v.y, (float)v.z};
}

static inline quat from_quat(zanim_quat q)
{
    return (quat){q.w, q.x, q.y, q.z};
}

static inline quat inverse(quat q)
{
    return (quat){q.w, -q.x, -q.y, -q.z};
}

static inline bool bounded(vec v, double maximum)
{
    return fabs(v.x) <= maximum && fabs(v.y) <= maximum && fabs(v.z) <= maximum;
}

bool zrb_overlap(const void *a, size_t an, const void *b, size_t bn);
bool zrb_sample(const zanim_trs *in, const zdq_pose *alignment, zanim_trs *out);
zanim_quat zrb_normalize(quat q);
quat zrb_mul(quat a, quat b);
quat zrb_rotation(vec rotation_vector);
vec zrb_error(quat a, quat b);
quat zrb_arc(vec a, vec b);
bool zrb_pelvis_frame(const vec *p, quat *out);

void zrb_seed(struct zragblend *s);
void zrb_track_residual(struct zragblend *s, const zanim_trs *prior, double dt);
bool zrb_physics(struct zragblend *s, double dt);
bool zrb_output(const struct zragblend *s, zanim_trs *out);
void zrb_advance_recovery(struct zragblend *s, double dt);

#endif
