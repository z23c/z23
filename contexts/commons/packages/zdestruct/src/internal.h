/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZDS_INTERNAL_H
#define ZDS_INTERNAL_H

#include <zdestruct/zdestruct.h>

#include <math.h>

typedef struct zcontract_vec3d v3;
typedef struct zcontract_quatd quat;

static inline v3 add(v3 a, v3 b)
{
    return (v3){a.x + b.x, a.y + b.y, a.z + b.z};
}

static inline v3 sub(v3 a, v3 b)
{
    return (v3){a.x - b.x, a.y - b.y, a.z - b.z};
}

static inline v3 scale(v3 a, double s)
{
    return (v3){a.x * s, a.y * s, a.z * s};
}

static inline double dot(v3 a, v3 b)
{
    return a.x * b.x + a.y * b.y + a.z * b.z;
}

static inline v3 cross(v3 a, v3 b)
{
    return (v3){a.y * b.z - a.z * b.y, a.z * b.x - a.x * b.z,
                a.x * b.y - a.y * b.x};
}

static inline double norm(v3 a)
{
    return hypot(hypot(a.x, a.y), a.z);
}

static inline v3 unit(v3 a, double length)
{
    return (v3){a.x / length, a.y / length, a.z / length};
}

static inline v3 vec(const double a[3])
{
    return (v3){a[0], a[1], a[2]};
}

static inline bool finite_vec(v3 a)
{
    return isfinite(a.x) && isfinite(a.y) && isfinite(a.z);
}

static inline v3 lower(v3 a, v3 b)
{
    return (v3){fmin(a.x, b.x), fmin(a.y, b.y), fmin(a.z, b.z)};
}

static inline v3 upper(v3 a, v3 b)
{
    return (v3){fmax(a.x, b.x), fmax(a.y, b.y), fmax(a.z, b.z)};
}

static inline v3 rotate(quat q, v3 v)
{
    v3 axis = {q.x, q.y, q.z};
    v3 twice = scale(cross(axis, v), 2.0);
    return add(v, add(scale(twice, q.w), cross(axis, twice)));
}

struct zds_range {
    const void *ptr;
    size_t size;
};

bool zds_disjoint(const struct zds_range *ranges, size_t n);
bool zds_counts_valid(const struct zds_structure *s);
bool zds_tensor_valid(const double m[3][3]);
void zds_principal(const double m[3][3], double principal[3]);
v3 zds_solve(const double m[3][3], v3 rhs);
bool zds_clip(struct zds_mesh *mesh, v3 mid, v3 normal, uint16_t neighbor);
bool zds_measure(struct zds_cell *c, v3 origin, double length, double density);
double zds_contact(const struct zds_mesh *mesh, struct zds_face face, v3 *center);
bool zds_promote(struct zds_structure *s, uint16_t id,
                 const struct zds_island *parent, v3 point, v3 impulse);

#endif
