/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZML_VEC_H
#define ZML_VEC_H

#include "zmeshlet/zmeshlet.h"

#include <float.h>
#include <math.h>

/* Private double-precision helpers shared by the geometry passes. */
struct zml_v { double x, y, z; };

static inline struct zml_v zml_point(struct zmsh_vec3 p)
{
    return (struct zml_v){p.x, p.y, p.z};
}

static inline struct zml_v zml_add(struct zml_v a, struct zml_v b)
{
    return (struct zml_v){a.x + b.x, a.y + b.y, a.z + b.z};
}

static inline struct zml_v zml_sub(struct zml_v a, struct zml_v b)
{
    return (struct zml_v){a.x - b.x, a.y - b.y, a.z - b.z};
}

static inline struct zml_v zml_scale(struct zml_v a, double s)
{
    return (struct zml_v){a.x * s, a.y * s, a.z * s};
}

static inline double zml_dot(struct zml_v a, struct zml_v b)
{
    return a.x * b.x + a.y * b.y + a.z * b.z;
}

static inline struct zml_v zml_cross(struct zml_v a, struct zml_v b)
{
    return (struct zml_v){a.y * b.z - a.z * b.y, a.z * b.x - a.x * b.z,
                          a.x * b.y - a.y * b.x};
}

static inline struct zml_v zml_unit(struct zml_v a)
{
    double len = sqrt(zml_dot(a, a));
    return len > 0 ? zml_scale(a, 1 / len) : (struct zml_v){0};
}

static inline bool zml_finite(struct zmsh_vec3 p)
{
    return isfinite(p.x) && isfinite(p.y) && isfinite(p.z);
}

static inline bool zml_view_valid(const struct zml_cluster_view *v)
{
    if (!v || !v->positions || !v->vert_ids || !v->local_tris || !v->id_count ||
        v->id_count > ZMESHLET_MAX_VERTS || !v->tri_count ||
        v->tri_count > ZMESHLET_MAX_TRIS) return false;
    for (uint32_t i = 0; i < v->id_count; ++i)
        if (v->vert_ids[i] >= v->vert_count || !zml_finite(v->positions[v->vert_ids[i]]))
            return false;
    for (uint32_t i = 0; i < 3 * v->tri_count; ++i)
        if (v->local_tris[i] >= v->id_count) return false;
    return true;
}

#endif
